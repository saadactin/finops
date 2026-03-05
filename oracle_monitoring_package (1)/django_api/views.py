

from rest_framework.decorators import api_view
from rest_framework.decorators import throttle_classes
from rest_framework.response import Response
from django.shortcuts import render, redirect, get_object_or_404
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.models import User, Group
from django.contrib.auth.decorators import login_required
from django.views.decorators.http import require_http_methods
from django.http import HttpResponse, HttpResponseForbidden, JsonResponse
from django.db.models import Avg, Max, Min, Q, Count, Sum
from django.db import transaction
from django.utils import timezone
from django.utils.dateparse import parse_datetime
from django.conf import settings
from django.core.mail import send_mail
from django.core.cache import cache
from .auth_utils import (
    role_required,
    user_has_permission,
    get_user_role,
    get_user_display_name,
    get_accessible_agent_names,
    can_access_agent,
    get_accessible_cloud_account_ids,
    get_accessible_cloud_providers,
    PERM_INFRA_MANAGE,
    PERM_CLOUD_DISCOVERY,
    PERM_CLOUD_ACCOUNT_MANAGE,
)
from .throttles import AgentIngestThrottle
from .models import (
    Agent, AgentHeartbeat, SystemMetric, InstanceMetric, ProcessSample, ServiceStatus,
    Incident, DowntimeHistory, SLASummary, WebNotification,
    AgentMetric, WaitEventMetric, SqlPerformanceMetric, WaitSqlSample, OracleDbSnapshot, SqlServerDbSnapshot,
    RCAReport, CloudAccount, OracleTenancy, OracleCompartment, OracleResource, AwsResource, AzureResource,
    RegisteredInfraTarget, AppUserProfile, UserCloudAccess, UserInstanceAccess
)
from datetime import datetime, date, time as dt_time, timedelta, timezone as dt_timezone
from collections import defaultdict
from urllib.parse import quote
from io import BytesIO
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
from decimal import Decimal
import csv
import ast
import json
import os
import re
import time
import random


def _deny_if_missing_permission(request, permission):
    if user_has_permission(request.user, permission):
        return None
    return HttpResponseForbidden("Insufficient permissions")


def _accessible_agent_names_for_user(user):
    return set(get_accessible_agent_names(user))


def _deny_if_no_agent_access(request, agent_name):
    if can_access_agent(request.user, agent_name):
        return None
    return HttpResponseForbidden("Insufficient permissions")


def _accessible_cloud_account_ids_for_user(user, provider=None):
    return set(get_accessible_cloud_account_ids(user, provider=provider))


def _run_cloud_auto_discovery_scoped(provider, discover_fn, accessible_account_ids, force=False, account_id=None):
    if account_id:
        if account_id not in accessible_account_ids:
            return {"ran": 0, "errors": ["Insufficient permissions for selected cloud account."], "interval_minutes": _cloud_discovery_interval_minutes()}
        return _run_cloud_auto_discovery(provider, discover_fn, force=force, account_id=account_id)

    ran = 0
    errors = []
    interval = _cloud_discovery_interval_minutes()
    for cid in sorted(accessible_account_ids):
        result = _run_cloud_auto_discovery(provider, discover_fn, force=force, account_id=cid)
        ran += int(result.get("ran") or 0)
        errors.extend(list(result.get("errors") or []))
    return {"ran": ran, "errors": errors, "interval_minutes": interval}


def _external_agent_monitoring_critical_count():
    api_base_url = str(
        getattr(settings, "ACTINSIGHTS_API_BASE_URL", "")
        or os.getenv("ACTINSIGHTS_API_BASE_URL", "https://assetapi.actinsights.in:8443")
    ).rstrip("/")
    username = str(
        getattr(settings, "ACTINSIGHTS_API_USERNAME", "")
        or os.getenv("ACTINSIGHTS_API_USERNAME", "")
    ).strip()
    password = str(
        getattr(settings, "ACTINSIGHTS_API_PASSWORD", "")
        or os.getenv("ACTINSIGHTS_API_PASSWORD", "")
    ).strip()
    timeout_sec = max(
        int(
            getattr(settings, "ACTINSIGHTS_API_TIMEOUT_SEC", 0)
            or os.getenv("ACTINSIGHTS_API_TIMEOUT_SEC", "20")
        ),
        5,
    )
    verify_ssl_setting = (
        getattr(settings, "ACTINSIGHTS_API_VERIFY_SSL", None)
        if getattr(settings, "ACTINSIGHTS_API_VERIFY_SSL", None) is not None
        else os.getenv("ACTINSIGHTS_API_VERIFY_SSL", "1")
    )
    ca_bundle_path = str(
        getattr(settings, "ACTINSIGHTS_API_CA_BUNDLE", "")
        or os.getenv("ACTINSIGHTS_API_CA_BUNDLE", "")
    ).strip()
    if isinstance(verify_ssl_setting, bool):
        verify_ssl = verify_ssl_setting
    else:
        verify_ssl = str(verify_ssl_setting).strip().lower() in {"1", "true", "yes", "on"}
    verify_arg = ca_bundle_path if ca_bundle_path else verify_ssl

    if not (api_base_url and username and password):
        return None

    try:
        import requests
    except Exception:
        return None

    if verify_arg is False:
        try:
            import urllib3
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        except Exception:
            pass

    try:
        login_resp = requests.post(
            f"{api_base_url}/api/auth/login",
            data={"username": username, "password": password},
            timeout=min(timeout_sec, 8),
            verify=verify_arg,
        )
        if login_resp.status_code >= 400:
            return None
        login_json = login_resp.json() if login_resp.content else {}
        token = str(login_json.get("access_token") or "").strip() if isinstance(login_json, dict) else ""
        if not token:
            return None
        live_resp = requests.get(
            f"{api_base_url}/api/metrics/agents/live",
            headers={"Authorization": f"Bearer {token}"},
            timeout=min(timeout_sec, 8),
            verify=verify_arg,
        )
        if live_resp.status_code >= 400:
            return None
        payload = live_resp.json()
    except Exception:
        return None

    if not isinstance(payload, list):
        return None

    def _to_float(value, default=0.0):
        try:
            return float(value)
        except Exception:
            return float(default)

    def _max_disk_percent(value):
        if isinstance(value, dict):
            vals = [_to_float(v, 0.0) for v in value.values()]
            return max(vals) if vals else 0.0
        return _to_float(value, 0.0)

    critical_count = 0
    for item in payload:
        if not isinstance(item, dict):
            continue
        status = str(item.get("status", "") or "").strip().lower()
        cpu_value = _to_float(item.get("cpu_usage"), 0.0)
        memory_value = _to_float(item.get("memory_percent"), 0.0)
        disk_value = _max_disk_percent(item.get("disk_percent"))
        open_ports_count = int(_to_float(item.get("open_ports_count"), 0))

        severity_rank = 0
        if status != "online":
            severity_rank = max(severity_rank, 2)
        if cpu_value >= 90:
            severity_rank = max(severity_rank, 2)
        elif cpu_value >= 75:
            severity_rank = max(severity_rank, 1)
        if memory_value >= 92:
            severity_rank = max(severity_rank, 2)
        elif memory_value >= 82:
            severity_rank = max(severity_rank, 1)
        if disk_value >= 95:
            severity_rank = max(severity_rank, 2)
        elif disk_value >= 85:
            severity_rank = max(severity_rank, 1)
        if open_ports_count >= 55:
            severity_rank = max(severity_rank, 2)
        elif open_ports_count >= 35:
            severity_rank = max(severity_rank, 1)

        if severity_rank >= 2:
            critical_count += 1

    return int(critical_count)


def _external_agent_monitoring_status_summary():
    api_base_url = str(
        getattr(settings, "ACTINSIGHTS_API_BASE_URL", "")
        or os.getenv("ACTINSIGHTS_API_BASE_URL", "https://assetapi.actinsights.in:8443")
    ).rstrip("/")
    username = str(
        getattr(settings, "ACTINSIGHTS_API_USERNAME", "")
        or os.getenv("ACTINSIGHTS_API_USERNAME", "")
    ).strip()
    password = str(
        getattr(settings, "ACTINSIGHTS_API_PASSWORD", "")
        or os.getenv("ACTINSIGHTS_API_PASSWORD", "")
    ).strip()
    timeout_sec = max(
        int(
            getattr(settings, "ACTINSIGHTS_API_TIMEOUT_SEC", 0)
            or os.getenv("ACTINSIGHTS_API_TIMEOUT_SEC", "20")
        ),
        5,
    )
    verify_ssl_setting = (
        getattr(settings, "ACTINSIGHTS_API_VERIFY_SSL", None)
        if getattr(settings, "ACTINSIGHTS_API_VERIFY_SSL", None) is not None
        else os.getenv("ACTINSIGHTS_API_VERIFY_SSL", "1")
    )
    ca_bundle_path = str(
        getattr(settings, "ACTINSIGHTS_API_CA_BUNDLE", "")
        or os.getenv("ACTINSIGHTS_API_CA_BUNDLE", "")
    ).strip()
    if isinstance(verify_ssl_setting, bool):
        verify_ssl = verify_ssl_setting
    else:
        verify_ssl = str(verify_ssl_setting).strip().lower() in {"1", "true", "yes", "on"}
    verify_arg = ca_bundle_path if ca_bundle_path else verify_ssl

    if not (api_base_url and username and password):
        return None

    try:
        import requests
    except Exception:
        return None

    if verify_arg is False:
        try:
            import urllib3
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        except Exception:
            pass

    try:
        login_resp = requests.post(
            f"{api_base_url}/api/auth/login",
            data={"username": username, "password": password},
            timeout=min(timeout_sec, 8),
            verify=verify_arg,
        )
        if login_resp.status_code >= 400:
            return None
        login_json = login_resp.json() if login_resp.content else {}
        token = str(login_json.get("access_token") or "").strip() if isinstance(login_json, dict) else ""
        if not token:
            return None
        live_resp = requests.get(
            f"{api_base_url}/api/metrics/agents/live",
            headers={"Authorization": f"Bearer {token}"},
            timeout=min(timeout_sec, 8),
            verify=verify_arg,
        )
        if live_resp.status_code >= 400:
            return None
        payload = live_resp.json()
    except Exception:
        return None

    if not isinstance(payload, list):
        return None

    from urllib.parse import quote

    def _to_float(value, default=0.0):
        try:
            return float(value)
        except Exception:
            return float(default)

    total = 0
    online = 0
    offline = 0
    status_map = {}
    rows = []
    for item in payload:
        if not isinstance(item, dict):
            continue
        total += 1
        st = str(item.get("status", "") or "").strip().lower()
        host_name = str(item.get("hostname") or item.get("agent_name") or "-").strip() or "-"
        host_key = host_name.lower()
        if host_key:
            status_map[host_key] = st
        if st == "online":
            online += 1
        elif st == "offline":
            offline += 1
        rows.append(
            {
                "agent_name": host_name,
                "status": "Online" if st == "online" else "Offline" if st == "offline" else "Unknown",
                "is_online": (st == "online"),
                "host_cpu": _to_float(item.get("cpu_usage"), 0.0),
                "host_memory": _to_float(item.get("memory_percent"), 0.0),
                "action_url": f"/monitor/agent-monitoring/{quote(host_name, safe='')}/",
            }
        )

    rows.sort(key=lambda r: (0 if not r["is_online"] else 1, r["agent_name"].lower()))
    return {
        "total": int(total),
        "online": int(online),
        "offline": int(offline),
        "status_map": status_map,
        "rows": rows,
    }


def _external_agent_hardening_failed_summary(host_rows):
    api_base_url = str(
        getattr(settings, "ACTINSIGHTS_API_BASE_URL", "")
        or os.getenv("ACTINSIGHTS_API_BASE_URL", "https://assetapi.actinsights.in:8443")
    ).rstrip("/")
    username = str(
        getattr(settings, "ACTINSIGHTS_API_USERNAME", "")
        or os.getenv("ACTINSIGHTS_API_USERNAME", "")
    ).strip()
    password = str(
        getattr(settings, "ACTINSIGHTS_API_PASSWORD", "")
        or os.getenv("ACTINSIGHTS_API_PASSWORD", "")
    ).strip()
    timeout_sec = max(
        int(
            getattr(settings, "ACTINSIGHTS_API_TIMEOUT_SEC", 0)
            or os.getenv("ACTINSIGHTS_API_TIMEOUT_SEC", "20")
        ),
        5,
    )
    verify_ssl_setting = (
        getattr(settings, "ACTINSIGHTS_API_VERIFY_SSL", None)
        if getattr(settings, "ACTINSIGHTS_API_VERIFY_SSL", None) is not None
        else os.getenv("ACTINSIGHTS_API_VERIFY_SSL", "1")
    )
    ca_bundle_path = str(
        getattr(settings, "ACTINSIGHTS_API_CA_BUNDLE", "")
        or os.getenv("ACTINSIGHTS_API_CA_BUNDLE", "")
    ).strip()
    if isinstance(verify_ssl_setting, bool):
        verify_ssl = verify_ssl_setting
    else:
        verify_ssl = str(verify_ssl_setting).strip().lower() in {"1", "true", "yes", "on"}
    verify_arg = ca_bundle_path if ca_bundle_path else verify_ssl

    if not (api_base_url and username and password):
        return None

    try:
        import requests
    except Exception:
        return None

    if verify_arg is False:
        try:
            import urllib3
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        except Exception:
            pass

    try:
        login_resp = requests.post(
            f"{api_base_url}/api/auth/login",
            data={"username": username, "password": password},
            timeout=min(timeout_sec, 8),
            verify=verify_arg,
        )
        if login_resp.status_code >= 400:
            return None
        login_json = login_resp.json() if login_resp.content else {}
        token = str(login_json.get("access_token") or "").strip() if isinstance(login_json, dict) else ""
        if not token:
            return None
    except Exception:
        return None

    headers = {"Authorization": f"Bearer {token}"}
    rows = []
    for host_row in (host_rows or []):
        host = str(host_row.get("agent_name") or "").strip()
        if not host:
            continue
        detail_url = f"{api_base_url}/api/agents/{quote(host, safe='')}"
        try:
            detail_resp = requests.get(
                detail_url,
                headers=headers,
                timeout=min(timeout_sec, 8),
                verify=verify_arg,
            )
            if detail_resp.status_code >= 400:
                continue
            detail_payload = detail_resp.json()
        except Exception:
            continue
        if not isinstance(detail_payload, dict):
            continue

        hardening_checks = detail_payload.get("hardening_checks")
        if not isinstance(hardening_checks, dict):
            hardening_checks = {}

        failed_checks = []
        for key, value in hardening_checks.items():
            if isinstance(value, dict):
                status_value = str(value.get("status", "")).strip().upper()
                if status_value == "FAIL":
                    failed_checks.append(str(key))
                continue
            if str(value).strip().upper() == "FAIL":
                failed_checks.append(str(key))

        rows.append(
            {
                "agent_name": host,
                "status": str(host_row.get("status") or "Unknown"),
                "failed_hardening_checks": len(failed_checks),
                "failed_checks": failed_checks[:8],
                "action_url": str(host_row.get("action_url") or "#"),
            }
        )

    rows.sort(
        key=lambda r: (
            -int(r.get("failed_hardening_checks") or 0),
            0 if str(r.get("status") or "").strip().lower() == "offline" else 1,
            str(r.get("agent_name") or "").lower(),
        )
    )
    return rows


def _get_live_inr_rates(currency_codes):
    default_usd_inr = float(os.getenv("ACTMON_DASHBOARD_INR_PER_USD", "83"))
    default_eur_inr = float(os.getenv("ACTMON_DASHBOARD_INR_PER_EUR", "90"))
    default_gbp_inr = float(os.getenv("ACTMON_DASHBOARD_INR_PER_GBP", "105"))
    fallback_rates = {
        "INR": 1.0,
        "USD": default_usd_inr,
        "EUR": default_eur_inr,
        "GBP": default_gbp_inr,
    }
    normalized = {str(c or "").strip().upper() for c in (currency_codes or []) if str(c or "").strip()}
    if not normalized:
        return {"rates": fallback_rates, "source": "fallback"}

    cache_key = "dashboard_fx_inr_rates_v1"
    cached = cache.get(cache_key) or {}
    cached_rates = cached.get("rates") if isinstance(cached, dict) else None
    if isinstance(cached_rates, dict) and all(str(c).upper() in cached_rates for c in normalized):
        return {"rates": cached_rates, "source": "live-cache"}

    rates = dict(fallback_rates)
    try:
        import requests
        for code in sorted(normalized):
            if code == "INR":
                rates["INR"] = 1.0
                continue
            resp = requests.get(
                "https://api.frankfurter.app/latest",
                params={"from": code, "to": "INR"},
                timeout=5,
            )
            if resp.status_code >= 400:
                continue
            payload = resp.json() if resp.content else {}
            if not isinstance(payload, dict):
                continue
            parsed_rates = payload.get("rates")
            if not isinstance(parsed_rates, dict):
                continue
            inr_rate = parsed_rates.get("INR")
            if inr_rate is None:
                continue
            rates[code] = float(inr_rate)
        cache.set(cache_key, {"rates": rates}, timeout=900)
        return {"rates": rates, "source": "live"}
    except Exception:
        return {"rates": rates, "source": "fallback"}


@api_view(['POST'])
@throttle_classes([AgentIngestThrottle])
def receive_agent_data(request):
    data = request.data
    required_fields = ['agent_name', 'timestamp', 'active_sessions', 'db_cpu', 
                      'logical_reads', 'host_cpu', 'host_memory', 'uptime']
    
    # Validate required fields
    missing_fields = [field for field in required_fields if field not in data]
    if missing_fields:
        return Response(
            {"status": "error", "message": f"Missing fields: {missing_fields}"}, 
            status=400
        )
    
    try:
        request_token = request.headers.get("X-Agent-Token", "")
        shared_token = settings.AGENT_SHARED_TOKEN or ""
        if shared_token and request_token != shared_token:
            return Response({"status": "error", "message": "Invalid agent token"}, status=401)

        sample_time = parse_datetime(data["timestamp"])
        if sample_time is None:
            sample_time = datetime.fromisoformat(data["timestamp"])
        if timezone.is_naive(sample_time):
            sample_time = timezone.make_aware(sample_time, dt_timezone.utc)
        else:
            sample_time = sample_time.astimezone(dt_timezone.utc)
        wait_events_data = data.get("wait_events", [])
        sql_metrics_data = data.get("sql_metrics", [])
        wait_sql_samples_data = data.get("wait_sql_samples", [])
        oracle_snapshot_data = data.get("oracle_snapshot", {})
        sqlserver_snapshot_data = data.get("sqlserver_snapshot", {})
        process_samples_data = data.get("process_samples", [])
        service_status_data = data.get("service_status", [])
        instance_metrics_data = data.get("instance_metrics", [])
        db_type = str(data.get("db_type", "Oracle"))[:32]
        if db_type not in ("Oracle", "SQLServer", "MySQL", "PostgreSQL", "Other"):
            db_type = "Other"

        with transaction.atomic():
            agent_obj, _ = Agent.objects.get_or_create(
                agent_name=data["agent_name"],
                defaults={
                    "hostname": str(data.get("hostname", data["agent_name"]))[:255],
                    "ip_address": str(data.get("ip_address", ""))[:64],
                    "os_type": str(data.get("os_type", ""))[:64],
                    "agent_version": str(data.get("agent_version", "1.0.0"))[:32],
                    "environment": str(data.get("environment", "Development"))[:32],
                    "db_type": db_type,
                    "last_heartbeat": sample_time,
                    "last_seen_uptime": int(data["uptime"]),
                }
            )
            agent_obj.hostname = str(data.get("hostname", agent_obj.hostname or data["agent_name"]))[:255]
            agent_obj.ip_address = str(data.get("ip_address", agent_obj.ip_address))[:64]
            agent_obj.os_type = str(data.get("os_type", agent_obj.os_type))[:64]
            agent_obj.agent_version = str(data.get("agent_version", agent_obj.agent_version or "1.0.0"))[:32]
            agent_obj.db_type = db_type
            env = str(data.get("environment", agent_obj.environment or "Development"))[:32]
            if env not in ("Production", "UAT", "Development"):
                env = "Development"
            agent_obj.environment = env
            # Auto re-register agent in infra monitoring when it starts sending data again.
            if not agent_obj.infra_monitoring_enabled:
                agent_obj.infra_monitoring_enabled = True
            agent_obj.last_heartbeat = sample_time
            agent_obj.last_seen_uptime = int(data["uptime"])
            agent_obj.save()

            if not shared_token and agent_obj.auth_token and request_token and request_token != agent_obj.auth_token:
                return Response({"status": "error", "message": "Invalid per-agent token"}, status=401)
            if agent_obj.auth_token and request_token == "":
                return Response({"status": "error", "message": "Agent token required"}, status=401)

            AgentHeartbeat.objects.create(
                agent=agent_obj,
                timestamp=sample_time,
                uptime=int(data["uptime"]),
            )

            snapshot = AgentMetric.objects.create(
                agent_name=data["agent_name"],
                timestamp=sample_time,
                active_sessions=int(data["active_sessions"]),
                db_cpu=float(data["db_cpu"]),
                logical_reads=int(data["logical_reads"]),
                host_cpu=float(data["host_cpu"]),
                host_memory=float(data["host_memory"]),
                uptime=int(data["uptime"])
            )

            SystemMetric.objects.create(
                agent=agent_obj,
                timestamp=sample_time,
                cpu_percent=float(data["host_cpu"]),
                memory_percent=float(data["host_memory"]),
                logical_reads=int(data["logical_reads"]),
                disk_used_percent=float(data.get("disk_used_percent") or 0),
                net_in_bytes=int(data.get("net_in_bytes") or 0),
                net_out_bytes=int(data.get("net_out_bytes") or 0),
            )

            if wait_events_data:
                wait_events = [
                    WaitEventMetric(
                        snapshot=snapshot,
                        agent_name=snapshot.agent_name,
                        timestamp=sample_time,
                        event=str(item.get("event", ""))[:256],
                        wait_class=str(item.get("wait_class", ""))[:64],
                        total_waits=int(item.get("total_waits") or 0),
                        time_waited_micro=int(item.get("time_waited_micro") or 0),
                    )
                    for item in wait_events_data
                    if item.get("event")
                ]
                if wait_events:
                    WaitEventMetric.objects.bulk_create(wait_events, batch_size=100)

            if sql_metrics_data:
                sql_metrics = [
                    SqlPerformanceMetric(
                        snapshot=snapshot,
                        agent_name=snapshot.agent_name,
                        timestamp=sample_time,
                        sql_id=str(item.get("sql_id", ""))[:13],
                        plan_hash_value=item.get("plan_hash_value"),
                        parsing_schema_name=str(item.get("parsing_schema_name", ""))[:128],
                        module=str(item.get("module", ""))[:128],
                        sql_text=str(item.get("sql_text", "")),
                        executions_delta=int(item.get("executions_delta") or 0),
                        elapsed_time_delta=int(item.get("elapsed_time_delta") or 0),
                        cpu_time_delta=int(item.get("cpu_time_delta") or 0),
                        buffer_gets_delta=int(item.get("buffer_gets_delta") or 0),
                        disk_reads_delta=int(item.get("disk_reads_delta") or 0),
                        rows_processed_delta=int(item.get("rows_processed_delta") or 0),
                    )
                    for item in sql_metrics_data
                    if item.get("sql_id")
                ]
                if sql_metrics:
                    SqlPerformanceMetric.objects.bulk_create(sql_metrics, batch_size=100)

            if wait_sql_samples_data:
                wait_sql_samples = [
                    WaitSqlSample(
                        snapshot=snapshot,
                        agent_name=snapshot.agent_name,
                        timestamp=sample_time,
                        event=str(item.get("event", ""))[:256],
                        wait_class=str(item.get("wait_class", ""))[:64],
                        sql_id=str(item.get("sql_id", ""))[:13],
                        session_count=int(item.get("session_count") or 0),
                    )
                    for item in wait_sql_samples_data
                    if item.get("event") and item.get("sql_id")
                ]
                if wait_sql_samples:
                    WaitSqlSample.objects.bulk_create(wait_sql_samples, batch_size=100)

            if oracle_snapshot_data:
                OracleDbSnapshot.objects.create(
                    agent_name=snapshot.agent_name,
                    timestamp=sample_time,
                    db_overview=oracle_snapshot_data.get("db_overview", {}),
                    resource_utilization=oracle_snapshot_data.get("resource_utilization", {}),
                    session_activity=oracle_snapshot_data.get("session_activity", {}),
                    sql_performance=oracle_snapshot_data.get("sql_performance", {}),
                    tablespace_storage=oracle_snapshot_data.get("tablespace_storage", {}),
                    dataguard=oracle_snapshot_data.get("dataguard", {}),
                    locks_contention=oracle_snapshot_data.get("locks_contention", {}),
                    background_process=oracle_snapshot_data.get("background_process", {}),
                    redo_archive=oracle_snapshot_data.get("redo_archive", {}),
                    backup_rman=oracle_snapshot_data.get("backup_rman", {}),
                    security=oracle_snapshot_data.get("security", {}),
                    alerts=oracle_snapshot_data.get("alerts", {}),
                    configuration=oracle_snapshot_data.get("configuration", {}),
                    health_score=float(oracle_snapshot_data.get("health_score") or 0),
                )

            if sqlserver_snapshot_data:
                SqlServerDbSnapshot.objects.create(
                    agent_name=snapshot.agent_name,
                    timestamp=sample_time,
                    db_overview=sqlserver_snapshot_data.get("db_overview", {}),
                    resource_utilization=sqlserver_snapshot_data.get("resource_utilization", {}),
                    session_activity=sqlserver_snapshot_data.get("session_activity", {}),
                    sql_performance=sqlserver_snapshot_data.get("sql_performance", {}),
                    waits=sqlserver_snapshot_data.get("waits", {}),
                    storage=sqlserver_snapshot_data.get("storage", {}),
                    alerts=sqlserver_snapshot_data.get("alerts", {}),
                    configuration=sqlserver_snapshot_data.get("configuration", {}),
                    health_score=float(sqlserver_snapshot_data.get("health_score") or 0),
                )

            if process_samples_data:
                ProcessSample.objects.bulk_create([
                    ProcessSample(
                        agent=agent_obj,
                        timestamp=sample_time,
                        pid=int(p.get("pid") or 0),
                        name=str(p.get("name") or "")[:256],
                        cpu_percent=float(p.get("cpu_percent") or 0),
                        memory_percent=float(p.get("memory_percent") or 0),
                    )
                    for p in process_samples_data if p.get("name")
                ], batch_size=100)

            if service_status_data:
                ServiceStatus.objects.bulk_create([
                    ServiceStatus(
                        agent=agent_obj,
                        timestamp=sample_time,
                        service_name=str(s.get("service_name") or "")[:256],
                        status="Running" if str(s.get("status", "Running")).lower() == "running" else "Stopped",
                        restart_count=int(s.get("restart_count") or 0),
                        auto_restart_enabled=bool(s.get("auto_restart_enabled") or False),
                    )
                    for s in service_status_data if s.get("service_name")
                ], batch_size=100)

            if instance_metrics_data:
                for inst in instance_metrics_data:
                    iname = str(inst.get("instance_name") or "")[:128]
                    if not iname:
                        continue
                    status = "Running" if str(inst.get("status", "Running")).lower() == "running" else "Down"
                    itype = str(inst.get("instance_type", "Custom"))[:32]

                    prev = InstanceMetric.objects.filter(agent=agent_obj, instance_name=iname).order_by('-timestamp').first()
                    InstanceMetric.objects.create(
                        agent=agent_obj,
                        timestamp=sample_time,
                        instance_name=iname,
                        instance_type=itype if itype in ("Oracle", "MySQL", "Application", "Tomcat", "Custom") else "Custom",
                        status=status,
                        restart_count=int(inst.get("restart_count") or 0),
                        cpu_percent=float(inst.get("cpu_percent") or 0),
                        memory_percent=float(inst.get("memory_percent") or 0),
                    )
                    if prev and prev.status == "Down" and status == "Running":
                        open_down = DowntimeHistory.objects.filter(
                            agent=agent_obj, instance_name=iname, recovered_at__isnull=True
                        ).order_by('-down_start').first()
                        if open_down:
                            open_down.recovered_at = sample_time
                            open_down.duration_seconds = int((sample_time - open_down.down_start).total_seconds())
                            open_down.save()
                    elif prev and prev.status == "Running" and status == "Down":
                        DowntimeHistory.objects.create(
                            agent=agent_obj,
                            instance_name=iname,
                            instance_type=itype,
                            down_start=sample_time,
                        )

            # Incident + notification generation
            generated = []
            if float(data["host_cpu"]) > 95:
                generated.append(("Critical", "CPU usage above 95%", "Host CPU threshold exceeded"))
            if float(data["host_memory"]) > 90:
                generated.append(("Critical", "Host memory usage above 90%", "Host memory threshold exceeded"))
            if float(data.get("disk_used_percent") or 0) > 90:
                generated.append(("Warning", "Disk usage above 90%", "Disk threshold exceeded"))
            if int(data["active_sessions"]) > 200:
                generated.append(("Warning", "Database sessions high", "Active sessions above threshold"))
            if oracle_snapshot_data:
                for ts in oracle_snapshot_data.get("tablespace_storage", {}).get("tablespaces", []):
                    if float(ts.get("used_percent") or 0) > 90:
                        generated.append(("Warning", f"Tablespace {ts.get('tablespace_name')} above 90%", "Tablespace threshold crossed"))
                for proc in oracle_snapshot_data.get("background_process", {}).get("processes", []):
                    if int(proc.get("running_count") or 0) == 0:
                        generated.append(("Critical", f"Background process {proc.get('name')} not running", "Critical Oracle background process down"))

            for sev, title, desc in generated:
                incident = Incident.objects.create(
                    agent=agent_obj,
                    severity=sev,
                    description=desc,
                    start_time=sample_time,
                    is_active=True,
                )
                WebNotification.objects.create(
                    agent=agent_obj,
                    severity=sev,
                    title=title,
                    message=desc,
                )
                if settings.ENABLE_EMAIL_ALERTS and settings.ALERT_EMAIL_TO:
                    try:
                        send_mail(
                            subject=f"[{sev}] {agent_obj.agent_name} - {title}",
                            message=f"{desc}\nTime: {sample_time.isoformat()}",
                            from_email=settings.ALERT_EMAIL_FROM or None,
                            recipient_list=settings.ALERT_EMAIL_TO,
                            fail_silently=True,
                        )
                    except Exception:
                        pass

            # Monthly SLA update
            month = sample_time.strftime("%Y-%m")
            month_start = sample_time.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
            next_month = (month_start + timedelta(days=32)).replace(day=1)
            down_qs = DowntimeHistory.objects.filter(agent=agent_obj, down_start__lt=next_month)
            total_down = 0
            durations = []
            for d in down_qs:
                end = d.recovered_at or sample_time
                overlap_start = max(d.down_start, month_start)
                overlap_end = min(end, next_month)
                if overlap_end > overlap_start:
                    dur = int((overlap_end - overlap_start).total_seconds())
                    total_down += dur
                    durations.append(dur)
            month_seconds = int((next_month - month_start).total_seconds())
            uptime_pct = 100.0 * max(month_seconds - total_down, 0) / month_seconds if month_seconds else 100.0
            mttr = int(sum(durations) / len(durations)) if durations else 0
            mtbf = int((month_seconds - total_down) / len(durations)) if durations else month_seconds
            SLASummary.objects.update_or_create(
                agent=agent_obj,
                month=month,
                defaults={
                    "uptime_percentage": uptime_pct,
                    "total_downtime_seconds": total_down,
                    "mttr_seconds": mttr,
                    "mtbf_seconds": mtbf,
                },
            )

        return Response({"status": "success"})
    except (ValueError, TypeError) as e:
        return Response(
            {"status": "error", "message": f"Invalid data type: {str(e)}"}, 
            status=400
        )
    except Exception as e:
        return Response(
            {"status": "error", "message": str(e)}, 
            status=500
        )


@require_http_methods(["GET", "POST"])
def login_view(request):
    if request.user.is_authenticated:
        return redirect('dashboard')
    
    if request.method == 'POST':
        username = request.POST.get('username')
        password = request.POST.get('password')
        user = authenticate(request, username=username, password=password)
        
        if user is not None:
            login(request, user)
            return redirect('dashboard')
        else:
            return render(request, 'login.html', {'error': 'Invalid credentials'})
    
    return render(request, 'login.html')


def get_time_range(hours=24):
    """Get start and end datetime for filtering"""
    end = timezone.now()
    start = end - timedelta(hours=hours)
    return start, end


def format_seconds(seconds):
    seconds = max(int(seconds), 0)
    h = seconds // 3600
    m = (seconds % 3600) // 60
    s = seconds % 60
    return f"{h:02d}:{m:02d}:{s:02d}"


def to_local(dt):
    if not dt:
        return dt
    if timezone.is_naive(dt):
        dt = timezone.make_aware(dt, timezone.utc)
    return timezone.localtime(dt, timezone.get_current_timezone())


def local_label(dt, fmt="%Y-%m-%d %H:%M"):
    if not dt:
        return ""
    return to_local(dt).strftime(fmt)


def make_json_safe(value):
    if isinstance(value, dict):
        return {str(k): make_json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [make_json_safe(v) for v in value]
    if isinstance(value, (datetime, date, dt_time)):
        return value.isoformat()
    if isinstance(value, Decimal):
        return float(value)
    return value


def parse_point_time(value):
    if not value:
        return None
    parsed = parse_datetime(value)
    if parsed is None:
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError:
            return None
    if timezone.is_naive(parsed):
        return timezone.make_aware(parsed, timezone.get_current_timezone())
    return parsed


def smooth_zero_series(values):
    if not values:
        return values
    out = [float(v or 0) for v in values]
    non_zero_exists = any(v > 0 for v in out)
    if not non_zero_exists:
        return out

    # Forward fill zeros from last non-zero value.
    last = None
    for i, v in enumerate(out):
        if v > 0:
            last = v
        elif last is not None:
            out[i] = last

    # Backward fill leading zeros from next non-zero value.
    nxt = None
    for i in range(len(out) - 1, -1, -1):
        v = out[i]
        if v > 0:
            nxt = v
        elif nxt is not None:
            out[i] = nxt
    return out


def get_health_status(db_cpu, host_cpu, memory_percent, sessions):
    """Determine health status based on metrics"""
    if db_cpu > 90 or host_cpu > 90 or memory_percent > 85 or sessions > 200:
        return 'critical', '#dc3545'
    elif db_cpu > 70 or host_cpu > 70 or memory_percent > 70 or sessions > 100:
        return 'warning', '#ffc107'
    else:
        return 'healthy', '#28a745'


def _severity_rank(level):
    return {"healthy": 0, "warning": 1, "critical": 2}.get(level, 0)


def _max_severity(a, b):
    return a if _severity_rank(a) >= _severity_rank(b) else b


def _build_agent_infra_components(agent, reg_set=None):
    reg_set = reg_set or set()

    latest_instances = []
    seen_instances = set()
    for inst in InstanceMetric.objects.filter(agent=agent).order_by("-timestamp")[:250]:
        key = (inst.instance_name or "").strip().lower()
        if not key or key in seen_instances:
            continue
        seen_instances.add(key)
        latest_instances.append(inst)

    latest_services = []
    seen_services = set()
    for svc in ServiceStatus.objects.filter(agent=agent).order_by("-timestamp")[:350]:
        key = (svc.service_name or "").strip().lower()
        if not key or key in seen_services:
            continue
        seen_services.add(key)
        latest_services.append(svc)

    databases = []
    applications = []
    services = []
    for inst in latest_instances:
        entry = {"name": inst.instance_name, "subtype": inst.instance_type, "status": inst.status}
        if inst.instance_type in {"Oracle", "MySQL"}:
            databases.append(entry)
        elif inst.instance_type in {"Application", "Tomcat", "Custom"}:
            applications.append(entry)

    for svc in latest_services:
        svc_name = str(svc.service_name or "").strip()
        svc_lower = svc_name.lower()
        entry = {"name": svc_name, "subtype": "Service", "status": svc.status}
        if "tomcat" in svc_lower:
            applications.append({"name": svc_name, "subtype": "Tomcat", "status": svc.status})
        elif any(x in svc_lower for x in ["oracle", "tns", "listener", "sql", "postgres", "mysql"]):
            subtype = "Oracle" if "oracle" in svc_lower or "listener" in svc_lower else "DatabaseService"
            databases.append({"name": svc_name, "subtype": subtype, "status": svc.status})
        else:
            services.append(entry)

    def _unique_items(items):
        out = []
        seen = set()
        for it in items:
            key = (str(it.get("name") or "").strip().lower(), str(it.get("subtype") or "").strip().lower())
            if not key[0] or key in seen:
                continue
            seen.add(key)
            out.append(it)
        return out

    databases = _unique_items(databases)
    applications = _unique_items(applications)
    services = _unique_items(services)

    for d in databases:
        d["is_registered"] = ("database", d["name"].strip().lower(), d["subtype"].strip().lower()) in reg_set
    for a in applications:
        a["is_registered"] = ("application", a["name"].strip().lower(), a["subtype"].strip().lower()) in reg_set
    for s in services:
        s["is_registered"] = ("service", s["name"].strip().lower(), s["subtype"].strip().lower()) in reg_set

    return {"databases": databases, "applications": applications, "services": services}


def _assess_agent_sections(snapshot, top_sql):
    section_status = {
        "db_overview": "healthy",
        "resource": "healthy",
        "session": "healthy",
        "sql": "healthy",
        "tablespace": "healthy",
        "dataguard": "healthy",
        "locks": "healthy",
        "background": "healthy",
        "redo": "healthy",
        "backup": "healthy",
        "security": "healthy",
        "alerts": "healthy",
        "config": "healthy",
    }
    improvements = []

    if not snapshot:
        improvements.append("No Oracle snapshot in selected range. Keep the agent running and verify API ingestion.")
        return section_status, improvements

    db = snapshot.db_overview or {}
    resource = snapshot.resource_utilization or {}
    sess = snapshot.session_activity or {}
    tablespace = snapshot.tablespace_storage or {}
    dg = snapshot.dataguard or {}
    locks = snapshot.locks_contention or {}
    bg = snapshot.background_process or {}
    redo = snapshot.redo_archive or {}
    backup = snapshot.backup_rman or {}
    sec = snapshot.security or {}
    alerts = snapshot.alerts or {}
    config = snapshot.configuration or {}

    # 1) DB Overview
    open_mode = str(db.get("open_mode", "")).upper()
    if open_mode not in ("READ WRITE", "READ ONLY"):
        section_status["db_overview"] = "critical"
        improvements.append(f"Database open mode is {open_mode or 'UNKNOWN'}. Verify instance availability.")

    # 2) Resource
    host_cpu = float(resource.get("host_cpu_usage_pct") or 0)
    bchr = float(resource.get("buffer_cache_hit_ratio") or 0)
    if host_cpu > 90:
        section_status["resource"] = "critical"
        improvements.append("Host CPU is above 90%. Investigate top SQL/session CPU consumers.")
    elif host_cpu > 75:
        section_status["resource"] = "warning"
        improvements.append("Host CPU is above 75%. Monitor CPU trend and tune expensive SQL.")
    if bchr < 80:
        section_status["resource"] = _max_severity(section_status["resource"], "critical")
        improvements.append("Buffer cache hit ratio is low (<80%). Review buffer cache sizing and read-heavy SQL.")
    elif bchr < 90:
        section_status["resource"] = _max_severity(section_status["resource"], "warning")
        improvements.append("Buffer cache hit ratio is below 90%. Check physical read pressure.")

    # 3) Sessions
    active = int(sess.get("active_sessions") or 0)
    blocked = int(sess.get("blocked_sessions") or 0)
    if active > 200:
        section_status["session"] = "critical"
        improvements.append("Active sessions > 200. Investigate wait classes and connection burst.")
    elif active > 120:
        section_status["session"] = "warning"
        improvements.append("Active sessions > 120. Monitor load and pool sizing.")
    if blocked > 5:
        section_status["session"] = _max_severity(section_status["session"], "critical")
        improvements.append("Multiple blocked sessions detected (>5). Analyze lock chains.")
    elif blocked > 0:
        section_status["session"] = _max_severity(section_status["session"], "warning")
        improvements.append("Blocked sessions detected. Check blockers and long transactions.")

    # 4) SQL
    max_cpu_sql = 0
    max_elapsed_sql = 0
    for s in top_sql:
        max_cpu_sql = max(max_cpu_sql, int(getattr(s, "cpu_time_delta", 0) or 0))
        max_elapsed_sql = max(max_elapsed_sql, int(getattr(s, "elapsed_time_delta", 0) or 0))
    if max_cpu_sql > 300000000 or max_elapsed_sql > 400000000:
        section_status["sql"] = "critical"
        improvements.append("Top SQL deltas are very high. Tune top SQL IDs and execution plans.")
    elif max_cpu_sql > 120000000 or max_elapsed_sql > 180000000:
        section_status["sql"] = "warning"
        improvements.append("High SQL CPU/elapsed deltas observed. Review top SQL list.")

    # 5) Tablespace
    ts_list = tablespace.get("tablespaces", []) or []
    max_ts = max([float(t.get("used_percent") or 0) for t in ts_list], default=0)
    if max_ts > 95:
        section_status["tablespace"] = "critical"
        improvements.append(f"Tablespace usage peaked at {max_ts:.1f}%. Add space or purge data.")
    elif max_ts > 85:
        section_status["tablespace"] = "warning"
        improvements.append(f"Tablespace usage is high ({max_ts:.1f}%). Plan growth actions.")

    # 6) Data Guard
    apply_lag = str(dg.get("apply_lag") or "")
    transport_lag = str(dg.get("transport_lag") or "")
    if any(x and x not in ("+00 00:00:00", "0", "00:00:00") for x in [apply_lag, transport_lag]):
        section_status["dataguard"] = "warning"
        improvements.append(f"Data Guard lag detected (apply={apply_lag}, transport={transport_lag}).")

    # 7) Locks
    blk = int(locks.get("blocking_locks") or 0)
    if blk > 10:
        section_status["locks"] = "critical"
        improvements.append("Blocking lock count is high (>10). Immediate lock contention analysis needed.")
    elif blk > 0:
        section_status["locks"] = "warning"
        improvements.append("Blocking locks detected. Review blockers and row lock waits.")

    # 8) Background process
    bg_rows = bg.get("processes", []) or []
    if not bg_rows:
        section_status["background"] = "warning"
        improvements.append("Background process stats unavailable. Verify privileges on v$bgprocess.")
    else:
        down = [p.get("name") for p in bg_rows if int(p.get("running_count") or 0) == 0]
        if down:
            section_status["background"] = "critical"
            improvements.append(f"Background process not running: {', '.join(down)}.")

    # 9) Redo/archive
    fra = float(redo.get("fra_usage_pct") or 0)
    if fra > 90:
        section_status["redo"] = "critical"
        improvements.append(f"FRA usage is {fra:.1f}%. Increase FRA size or delete/archive backups.")
    elif fra > 80:
        section_status["redo"] = "warning"
        improvements.append(f"FRA usage is {fra:.1f}%. Monitor redo/archive growth closely.")

    # 10) Backup
    bstatus = str(backup.get("last_backup_status") or "").upper()
    if not bstatus:
        section_status["backup"] = "warning"
        improvements.append("Backup status unavailable. Verify RMAN catalog/view access.")
    elif "FAILED" in bstatus:
        section_status["backup"] = "critical"
        improvements.append("Last RMAN backup failed. Validate backup jobs and media destinations.")
    elif "COMPLETED" not in bstatus:
        section_status["backup"] = "warning"
        improvements.append(f"Last RMAN status is {bstatus}. Confirm backup consistency.")

    # 11) Security
    failed_login = int(sec.get("failed_login_24h") or 0)
    locked_accounts = int(sec.get("locked_accounts") or 0)
    if failed_login > 100:
        section_status["security"] = "critical"
        improvements.append("Failed logins in 24h exceed 100. Investigate potential brute-force attempts.")
    elif failed_login > 20:
        section_status["security"] = "warning"
        improvements.append("Failed logins in 24h are elevated. Review authentication logs.")
    if locked_accounts > 50:
        section_status["security"] = _max_severity(section_status["security"], "warning")
        improvements.append("Large number of locked accounts detected. Validate account management policy.")

    # 12) Alerts
    alert_count = len(alerts.get("recent_alerts", []) or [])
    if alert_count > 25:
        section_status["alerts"] = "critical"
        improvements.append(f"{alert_count} alert log entries in 24h. Investigate recurring ORA/TNS issues.")
    elif alert_count > 0:
        section_status["alerts"] = "warning"
        improvements.append(f"{alert_count} alert log entries in 24h. Review recent critical messages.")

    # 14) Config
    non_defaults = len(config.get("non_default_parameters", []) or [])
    if non_defaults > 20:
        section_status["config"] = "warning"
        improvements.append("Many non-default parameters detected. Review and baseline configuration drift.")

    if not improvements:
        improvements.append("No major risk indicators detected. Continue monitoring trend stability.")
    return section_status, improvements


def get_issues(metrics):
    """Identify performance issues from metrics"""
    issues = []
    
    if not metrics.exists():
        return issues
    
    # High CPU utilization
    high_cpu = metrics.filter(db_cpu__gt=80).count()
    if high_cpu > len(metrics) * 0.3:
        issues.append({
            'type': 'High CPU',
            'severity': 'critical',
            'description': f'{high_cpu}/{metrics.count()} readings above 80%',
            'action': 'Check running queries and sessions'
        })
    
    # High active sessions
    high_sessions = metrics.filter(active_sessions__gt=150).count()
    if high_sessions > 0:
        issues.append({
            'type': 'High Session Count',
            'severity': 'warning',
            'description': f'{high_sessions} readings with >150 sessions',
            'action': 'Monitor session growth patterns'
        })
    
    # High host memory usage
    high_memory = metrics.filter(host_memory__gt=75).count()
    if high_memory > len(metrics) * 0.2:
        issues.append({
            'type': 'High Memory Usage',
            'severity': 'warning',
            'description': f'{high_memory}/{metrics.count()} host memory readings above 75%',
            'action': 'Review host memory consumers and OS process pressure'
        })
    
    # Logical reads spike
    latest = metrics.order_by('-timestamp').first()
    if latest and latest.logical_reads > 100000000:
        issues.append({
            'type': 'High Logical Reads',
            'severity': 'warning',
            'description': f'Latest reading: {latest.logical_reads:,}',
            'action': 'Check for full table scans and inefficient queries'
        })

    # High elapsed SQL time
    if latest:
        elapsed_spikes = SqlPerformanceMetric.objects.filter(
            agent_name=latest.agent_name,
            timestamp__gte=latest.timestamp - timedelta(hours=1),
            elapsed_time_delta__gt=5000000
        ).count()
        if elapsed_spikes > 0:
            issues.append({
                'type': 'High Elapsed Time',
                'severity': 'warning',
                'description': f'{elapsed_spikes} SQL samples above 5s elapsed delta',
                'action': 'Drill into top SQL by elapsed time'
            })
    
    return issues


def _agent_status_reasons(metric, heartbeat_age_seconds=None):
    reasons = []
    if metric.db_cpu > 90:
        reasons.append(f"DB CPU {metric.db_cpu:.1f}% > 90%")
    elif metric.db_cpu > 70:
        reasons.append(f"DB CPU {metric.db_cpu:.1f}% > 70%")

    if metric.host_cpu > 90:
        reasons.append(f"Host CPU {metric.host_cpu:.1f}% > 90%")
    elif metric.host_cpu > 70:
        reasons.append(f"Host CPU {metric.host_cpu:.1f}% > 70%")

    if metric.host_memory > 85:
        reasons.append(f"Memory {metric.host_memory:.1f}% > 85%")
    elif metric.host_memory > 70:
        reasons.append(f"Memory {metric.host_memory:.1f}% > 70%")

    if metric.active_sessions > 200:
        reasons.append(f"Active sessions {metric.active_sessions} > 200")
    elif metric.active_sessions > 100:
        reasons.append(f"Active sessions {metric.active_sessions} > 100")

    if heartbeat_age_seconds is not None and heartbeat_age_seconds > 120:
        reasons.append(f"No heartbeat for {int(heartbeat_age_seconds)}s")
    return reasons


def _agent_status_reason_items(metric, heartbeat_age_seconds=None):
    items = []
    if metric.db_cpu > 90:
        items.append({"text": f"DB CPU {metric.db_cpu:.1f}% > 90%", "metric": "db_cpu"})
    elif metric.db_cpu > 70:
        items.append({"text": f"DB CPU {metric.db_cpu:.1f}% > 70%", "metric": "db_cpu"})

    if metric.host_cpu > 90:
        items.append({"text": f"Host CPU {metric.host_cpu:.1f}% > 90%", "metric": "host_cpu"})
    elif metric.host_cpu > 70:
        items.append({"text": f"Host CPU {metric.host_cpu:.1f}% > 70%", "metric": "host_cpu"})

    if metric.host_memory > 85:
        items.append({"text": f"Memory {metric.host_memory:.1f}% > 85%", "metric": "host_memory"})
    elif metric.host_memory > 70:
        items.append({"text": f"Memory {metric.host_memory:.1f}% > 70%", "metric": "host_memory"})

    if metric.active_sessions > 200:
        items.append({"text": f"Active sessions {metric.active_sessions} > 200", "metric": "active_sessions"})
    elif metric.active_sessions > 100:
        items.append({"text": f"Active sessions {metric.active_sessions} > 100", "metric": "active_sessions"})

    if heartbeat_age_seconds is not None and heartbeat_age_seconds > 120:
        items.append({"text": f"No heartbeat for {int(heartbeat_age_seconds)}s", "metric": "host_cpu"})

    return items


def _build_oci_config_from_account(account, tenancy_ocid=None):
    tenancy_value = (tenancy_ocid or account.tenant_identifier or "").strip()
    def _normalize_region(raw_value):
        raw = str(raw_value or "").strip()
        if not raw:
            return ""
        # Canonical OCI region id (e.g. ap-mumbai-1).
        lowered = raw.lower()
        if re.match(r"^[a-z]{2}-[a-z0-9-]+-[0-9]+$", lowered):
            return lowered
        # Short home-region keys used by OCI tenancy response (e.g. BOM, IAD).
        short_map = {
            "BOM": "ap-mumbai-1",
            "HYD": "ap-hyderabad-1",
            "SIN": "ap-singapore-1",
            "TYO": "ap-tokyo-1",
            "ICN": "ap-chuncheon-1",
            "NRT": "ap-osaka-1",
            "IAD": "us-ashburn-1",
            "PHX": "us-phoenix-1",
            "SJC": "us-sanjose-1",
            "YUL": "ca-montreal-1",
            "YYZ": "ca-toronto-1",
            "FRA": "eu-frankfurt-1",
            "ZRH": "eu-zurich-1",
            "LHR": "uk-london-1",
            "GRU": "sa-saopaulo-1",
            "SYD": "ap-sydney-1",
            "MEL": "ap-melbourne-1",
            "JED": "me-jeddah-1",
            "DXB": "me-dubai-1",
        }
        return short_map.get(raw.upper(), raw)

    default_region = (
        _normalize_region(account.region)
        or _normalize_region(os.getenv("ACTMON_OCI_DEFAULT_REGION", "").strip())
        or _normalize_region(os.getenv("ACTMON_OCI_USAGE_REGION", "").strip())
        or "us-ashburn-1"
    )
    cfg = {
        "user": (account.oci_user_ocid or "").strip(),
        "fingerprint": (account.oci_fingerprint or "").strip(),
        "tenancy": tenancy_value,
        "region": default_region,
    }
    key_content = (account.oci_private_key_content or "").strip()
    # If pasted with escaped newlines, normalize to PEM format.
    if "\\n" in key_content and "\n" not in key_content:
        key_content = key_content.replace("\\n", "\n")
    if key_content.startswith('"') and key_content.endswith('"'):
        key_content = key_content[1:-1]
    key_path = (account.oci_private_key_path or "").strip()
    passphrase = (account.oci_passphrase or "").strip()
    if key_content:
        cfg["key_content"] = key_content
    elif key_path:
        cfg["key_file"] = key_path
    if passphrase:
        cfg["pass_phrase"] = passphrase
    return cfg


def _oci_auth_context(config, account=None):
    key_content = str(config.get("key_content") or "")
    header = ""
    if key_content:
        lines = key_content.splitlines()
        header = (lines[0] if lines else "").strip()
    if "ENCRYPTED PRIVATE KEY" in header:
        key_kind = "encrypted_private_key"
    elif "PRIVATE KEY" in header:
        key_kind = "private_key"
    elif key_content:
        key_kind = "key_content_non_pem"
    else:
        key_kind = "key_file"
    return (
        f"account={(getattr(account, 'account_name', None) or '-')}"
        f" | account_id={(getattr(account, 'id', None) or '-')}"
        f" | configured_region={(config.get('region') or '-')}"
        f" | key_source={'key_content' if key_content else 'key_file'}"
        f" | key_kind={key_kind}"
        f" | passphrase_set={'yes' if config.get('pass_phrase') else 'no'}"
    )


def _extract_oci_error_fields(ex):
    fields = {}
    attr_map = {
        "status": "status",
        "code": "code",
        "message": "message",
        "operation_name": "operation_name",
        "request_endpoint": "request_endpoint",
        "target_service": "target_service",
        "opc_request_id": "opc_request_id",
    }
    for attr, key in attr_map.items():
        v = getattr(ex, attr, None)
        if v not in (None, ""):
            fields[key] = v

    if not fields:
        raw = str(ex or "").strip()
        parsed = None
        if raw.startswith("{") and raw.endswith("}"):
            try:
                parsed = ast.literal_eval(raw)
            except Exception:
                parsed = None
        if isinstance(parsed, dict):
            fields["status"] = parsed.get("status")
            fields["code"] = parsed.get("code")
            fields["message"] = parsed.get("message")
            fields["operation_name"] = parsed.get("operation_name")
            fields["request_endpoint"] = parsed.get("request_endpoint")
            fields["target_service"] = parsed.get("target_service")
            fields["opc_request_id"] = parsed.get("opc-request-id") or parsed.get("opc_request_id")
    return fields


def _format_oci_error(ex, context):
    f = _extract_oci_error_fields(ex)
    if not f:
        return f"{context}: {ex}"
    parts = [context]
    if f.get("target_service"):
        parts.append(f"service={f.get('target_service')}")
    if f.get("status") is not None:
        parts.append(f"status={f.get('status')}")
    if f.get("code"):
        parts.append(f"code={f.get('code')}")
    if f.get("operation_name"):
        parts.append(f"operation={f.get('operation_name')}")
    if f.get("opc_request_id"):
        parts.append(f"opc_request_id={f.get('opc_request_id')}")
    if f.get("request_endpoint"):
        parts.append(f"endpoint={f.get('request_endpoint')}")
    if f.get("message"):
        parts.append(f"message={f.get('message')}")
    lower_code = str(f.get("code") or "").lower()
    lower_msg = str(f.get("message") or "").lower()
    if lower_code == "notauthenticated" or "authentication" in lower_msg:
        parts.append(
            "hint=Verify tenancy/user OCID, fingerprint, matching private key, passphrase (if encrypted), and system clock."
        )
    return " | ".join(str(x) for x in parts if str(x).strip())


def _oracle_auto_discover(account, tenancy_obj=None):
    try:
        import oci
    except Exception as ex:
        raise RuntimeError(f"OCI SDK not available: {ex}")

    tenancy_ocid = tenancy_obj.tenancy_ocid if tenancy_obj else account.tenant_identifier
    config = _build_oci_config_from_account(account, tenancy_ocid=tenancy_ocid)
    required = ["user", "fingerprint", "tenancy"]
    missing = [k for k in required if not config.get(k)]
    if missing:
        raise RuntimeError(f"Missing OCI credentials/settings: {', '.join(missing)}")
    tenancy_value = str(config.get("tenancy") or "").strip()
    if not re.match(r"^ocid1\.tenancy\..+", tenancy_value):
        raise RuntimeError(
            "Invalid tenancy OCID format. Expected value like 'ocid1.tenancy.oc1..xxxx'. "
            "Update Tenant Identifier (or Tenancy OCID)."
        )
    if not (config.get("key_content") or config.get("key_file")):
        raise RuntimeError("Missing OCI private key: provide key content or key file path.")
    if config.get("key_file") and not os.path.exists(config["key_file"]):
        raise RuntimeError(f"OCI key file not found: {config['key_file']}")

    try:
        identity = oci.identity.IdentityClient(config)
        tenancy_data = identity.get_tenancy(config["tenancy"]).data
    except Exception as ex:
        raise RuntimeError(
            _format_oci_error(ex, f"OCI identity authentication failed | {_oci_auth_context(config, account=account)}")
        ) from ex
    if tenancy_obj is None:
        tenancy_obj, _ = OracleTenancy.objects.update_or_create(
            cloud_account=account,
            tenancy_ocid=tenancy_data.id,
            defaults={
                "tenancy_name": tenancy_data.name or account.account_name,
                "home_region": tenancy_data.home_region_key or account.region,
                "is_active": True,
            },
        )
    else:
        tenancy_obj.tenancy_name = tenancy_obj.tenancy_name or tenancy_data.name or tenancy_obj.tenancy_ocid
        tenancy_obj.home_region = tenancy_obj.home_region or tenancy_data.home_region_key or account.region
        tenancy_obj.save(update_fields=["tenancy_name", "home_region"])
    # If account region is empty, auto-fill from tenancy home region.
    if not (account.region or "").strip() and (tenancy_obj.home_region or "").strip():
        account.region = tenancy_obj.home_region.strip()
        account.save(update_fields=["region", "updated_at"])

    compartments_resp = oci.pagination.list_call_get_all_results(
        identity.list_compartments,
        compartment_id=tenancy_obj.tenancy_ocid,
        compartment_id_in_subtree=True,
        access_level="ANY",
    )
    compartment_items = [c for c in (compartments_resp.data or []) if str(c.lifecycle_state) != "DELETED"]

    discovered_compartments = 0
    discovered_instances = 0
    discovered_storage = 0
    discovered_databases = 0
    discovered_networking = 0
    discovered_other = 0

    comp_map = {}
    for comp in compartment_items:
        comp_obj, _ = OracleCompartment.objects.update_or_create(
            tenancy=tenancy_obj,
            compartment_ocid=comp.id,
            defaults={
                "compartment_name": comp.name or comp.id,
                "parent_compartment": comp.compartment_id or "root",
                "lifecycle_state": str(comp.lifecycle_state or "ACTIVE"),
            },
        )
        comp_map[comp.id] = comp_obj
        discovered_compartments += 1

    # Scan all subscribed regions, not a single configured region.
    region_names = []
    try:
        subs = identity.list_region_subscriptions(tenancy_obj.tenancy_ocid).data or []
        for s in subs:
            rn = getattr(s, "region_name", None)
            if rn:
                region_names.append(str(rn))
    except Exception:
        pass
    if not region_names:
        region_names = [config.get("region")]
    region_names = [r for r in dict.fromkeys(region_names) if r]

    for region_name in region_names:
        region_config = dict(config)
        region_config["region"] = region_name

        compute = block = object_storage = database_client = network_client = lb_client = None
        object_storage_namespace = ""
        try:
            compute = oci.core.ComputeClient(region_config)
        except Exception:
            pass
        try:
            block = oci.core.BlockstorageClient(region_config)
        except Exception:
            pass
        try:
            object_storage = oci.object_storage.ObjectStorageClient(region_config)
            object_storage_namespace = object_storage.get_namespace().data
        except Exception:
            object_storage = None
        try:
            database_client = oci.database.DatabaseClient(region_config)
        except Exception:
            pass
        try:
            network_client = oci.core.VirtualNetworkClient(region_config)
        except Exception:
            pass
        try:
            lb_client = oci.load_balancer.LoadBalancerClient(region_config)
        except Exception:
            pass

        for comp in compartment_items:
            comp_obj = comp_map.get(comp.id)
            if not comp_obj:
                continue

            if compute:
                try:
                    inst_resp = oci.pagination.list_call_get_all_results(
                        compute.list_instances,
                        compartment_id=comp.id,
                    )
                    for inst in (inst_resp.data or []):
                        if str(inst.lifecycle_state) in {"TERMINATED", "TERMINATING"}:
                            continue
                        OracleResource.objects.update_or_create(
                            compartment=comp_obj,
                            resource_ocid=inst.id,
                            defaults={
                                "resource_type": "instance",
                                "resource_name": inst.display_name or inst.id,
                                "lifecycle_state": str(inst.lifecycle_state or "RUNNING"),
                                "shape_or_tier": str(getattr(inst, "shape", "") or ""),
                                "size_gb": 0,
                                "metadata": {
                                    "region": region_name,
                                    "availability_domain": getattr(inst, "availability_domain", ""),
                                    "fault_domain": getattr(inst, "fault_domain", ""),
                                },
                            },
                        )
                        discovered_instances += 1
                except Exception:
                    pass

            if block:
                try:
                    vol_resp = oci.pagination.list_call_get_all_results(
                        block.list_volumes,
                        compartment_id=comp.id,
                    )
                    for vol in (vol_resp.data or []):
                        if str(vol.lifecycle_state) in {"TERMINATED", "TERMINATING"}:
                            continue
                        size_gb = float(getattr(vol, "size_in_gbs", 0) or 0)
                        OracleResource.objects.update_or_create(
                            compartment=comp_obj,
                            resource_ocid=vol.id,
                            defaults={
                                "resource_type": "storage",
                                "resource_name": vol.display_name or vol.id,
                                "lifecycle_state": str(vol.lifecycle_state or "AVAILABLE"),
                                "shape_or_tier": str(getattr(vol, "volume_group_id", "") or ""),
                                "size_gb": size_gb,
                                "metadata": {
                                    "region": region_name,
                                    "availability_domain": getattr(vol, "availability_domain", ""),
                                },
                            },
                        )
                        discovered_storage += 1
                except Exception:
                    pass

            if object_storage and object_storage_namespace:
                try:
                    bkt_resp = oci.pagination.list_call_get_all_results(
                        object_storage.list_buckets,
                        namespace_name=object_storage_namespace,
                        compartment_id=comp.id,
                    )
                    for bkt in (bkt_resp.data or []):
                        size_gb = 0.0
                        approx_size = getattr(bkt, "approximate_size", None)
                        if approx_size:
                            try:
                                size_gb = float(approx_size) / (1024.0 * 1024.0 * 1024.0)
                            except Exception:
                                size_gb = 0.0
                        OracleResource.objects.update_or_create(
                            compartment=comp_obj,
                            resource_ocid=getattr(bkt, "id", "") or f"bucket::{region_name}::{comp.id}::{bkt.name}",
                            defaults={
                                "resource_type": "object_storage",
                                "resource_name": bkt.name or "bucket",
                                "lifecycle_state": str(getattr(bkt, "lifecycle_state", "") or "ACTIVE"),
                                "shape_or_tier": str(getattr(bkt, "storage_tier", "") or "STANDARD"),
                                "size_gb": size_gb,
                                "metadata": {
                                    "region": region_name,
                                    "namespace": object_storage_namespace,
                                    "approximate_count": getattr(bkt, "approximate_count", None),
                                    "approximate_size": approx_size,
                                },
                            },
                        )
                        discovered_storage += 1
                except Exception:
                    pass

            if database_client:
                try:
                    db_resp = oci.pagination.list_call_get_all_results(
                        database_client.list_db_systems,
                        compartment_id=comp.id,
                    )
                    for dbs in (db_resp.data or []):
                        if str(dbs.lifecycle_state) in {"TERMINATED", "TERMINATING"}:
                            continue
                        OracleResource.objects.update_or_create(
                            compartment=comp_obj,
                            resource_ocid=dbs.id,
                            defaults={
                                "resource_type": "database",
                                "resource_name": dbs.display_name or dbs.id,
                                "lifecycle_state": str(dbs.lifecycle_state or "AVAILABLE"),
                                "shape_or_tier": str(getattr(dbs, "shape", "") or ""),
                                "size_gb": 0,
                                "metadata": {
                                    "region": region_name,
                                    "cpu_core_count": getattr(dbs, "cpu_core_count", None),
                                    "db_version": getattr(dbs, "db_version", None),
                                },
                            },
                        )
                        discovered_databases += 1
                except Exception:
                    pass

                try:
                    ad_resp = oci.pagination.list_call_get_all_results(
                        database_client.list_autonomous_databases,
                        compartment_id=comp.id,
                    )
                    for adb in (ad_resp.data or []):
                        if str(adb.lifecycle_state) in {"TERMINATED", "TERMINATING"}:
                            continue
                        OracleResource.objects.update_or_create(
                            compartment=comp_obj,
                            resource_ocid=adb.id,
                            defaults={
                                "resource_type": "database",
                                "resource_name": adb.display_name or adb.id,
                                "lifecycle_state": str(adb.lifecycle_state or "AVAILABLE"),
                                "shape_or_tier": "autonomous",
                                "size_gb": float(getattr(adb, "data_storage_size_in_tbs", 0) or 0) * 1024.0,
                                "metadata": {
                                    "region": region_name,
                                    "cpu_core_count": getattr(adb, "cpu_core_count", None),
                                },
                            },
                        )
                        discovered_databases += 1
                except Exception:
                    pass

            if network_client:
                try:
                    vcn_resp = oci.pagination.list_call_get_all_results(
                        network_client.list_vcns,
                        compartment_id=comp.id,
                    )
                    for vcn in (vcn_resp.data or []):
                        OracleResource.objects.update_or_create(
                            compartment=comp_obj,
                            resource_ocid=vcn.id,
                            defaults={
                                "resource_type": "networking",
                                "resource_name": f"VCN: {vcn.display_name or vcn.id}",
                                "lifecycle_state": str(vcn.lifecycle_state or "AVAILABLE"),
                                "shape_or_tier": "vcn",
                                "size_gb": 0,
                                "metadata": {"region": region_name, "cidr_block": getattr(vcn, "cidr_block", "")},
                            },
                        )
                        discovered_networking += 1
                except Exception:
                    pass

            if lb_client:
                try:
                    lb_resp = oci.pagination.list_call_get_all_results(
                        lb_client.list_load_balancers,
                        compartment_id=comp.id,
                    )
                    for lb in (lb_resp.data or []):
                        OracleResource.objects.update_or_create(
                            compartment=comp_obj,
                            resource_ocid=lb.id,
                            defaults={
                                "resource_type": "networking",
                                "resource_name": f"LoadBalancer: {lb.display_name or lb.id}",
                                "lifecycle_state": str(lb.lifecycle_state or "ACTIVE"),
                                "shape_or_tier": "load_balancer",
                                "size_gb": 0,
                                "metadata": {"region": region_name, "shape_name": getattr(lb, "shape_name", "")},
                            },
                        )
                        discovered_networking += 1
                except Exception:
                    pass

    return {
        "tenancy": tenancy_obj.tenancy_name,
        "regions_scanned": len(region_names),
        "compartments": discovered_compartments,
        "instances": discovered_instances,
        "storage": discovered_storage,
        "databases": discovered_databases,
        "networking": discovered_networking,
        "other": discovered_other,
    }


@login_required(login_url='login')
@role_required(["Admin", "Operator", "Viewer"])
def dashboard(request):
    from .models import MongoConnection, PostgresConnection, ClickhouseConnection, MySQLConnection, OracleConnection
    import urllib.parse
    accessible_names = _accessible_agent_names_for_user(request.user)
    current_role = get_user_role(request.user)
    user_display_name = get_user_display_name(request.user)
    accessible_providers = set(get_accessible_cloud_providers(request.user))
    oracle_account_ids = _accessible_cloud_account_ids_for_user(request.user, provider="Oracle")
    azure_account_ids = _accessible_cloud_account_ids_for_user(request.user, provider="Azure")
    aws_account_ids = _accessible_cloud_account_ids_for_user(request.user, provider="AWS")
    infra_action = (request.GET.get("infra_action") or "").strip().lower()
    infra_agent_name = (request.GET.get("infra_agent") or "").strip()
    if infra_action in {"remove", "restore"} and infra_agent_name:
        deny = _deny_if_missing_permission(request, PERM_INFRA_MANAGE)
        if deny is not None:
            return deny
        if infra_agent_name not in accessible_names:
            return HttpResponseForbidden("Insufficient permissions")
        agent_obj = Agent.objects.filter(agent_name=infra_agent_name).first()
        if agent_obj:
            agent_obj.infra_monitoring_enabled = infra_action == "restore"
            agent_obj.save(update_fields=["infra_monitoring_enabled", "updated_at"])
        return redirect("/monitor/dashboard/")

    hours = int(request.GET.get('hours', 24))
    start_time, end_time = get_time_range(hours)

    env_filter = request.GET.get('environment', '').strip()
    os_filter = request.GET.get('os_type', '').strip()
    status_filter = request.GET.get('status', '').strip().lower()
    instance_type_filter = request.GET.get('instance_type', '').strip()

    # Dashboard host metrics should reflect all accessible registered agents.
    # infra_monitoring_enabled is used for infra workflows, not host inventory visibility.
    agents_qs = Agent.objects.filter(agent_name__in=accessible_names).order_by('agent_name')
    if env_filter:
        agents_qs = agents_qs.filter(environment=env_filter)
    if os_filter:
        agents_qs = agents_qs.filter(os_type=os_filter)
    
    # Get metrics
    agent_name_scope = list(agents_qs.values_list("agent_name", flat=True))
    metrics = AgentMetric.objects.filter(
        timestamp__range=[start_time, end_time],
        agent_name__in=agent_name_scope,
    ).order_by('-timestamp')
    
    # Latest metric per agent in selected time range
    latest_by_agent = {}
    for metric in metrics:
        if metric.agent_name not in latest_by_agent:
            latest_by_agent[metric.agent_name] = metric

    # Fallback: if no metric is present in the selected time window for an agent,
    # use the latest available metric so dashboard top CPU/memory is not misleadingly zero.
    missing_metric_agents = [name for name in agent_name_scope if name not in latest_by_agent]
    if missing_metric_agents:
        fallback_qs = AgentMetric.objects.filter(agent_name__in=missing_metric_agents).order_by("agent_name", "-timestamp")
        for metric in fallback_qs:
            if metric.agent_name not in latest_by_agent:
                latest_by_agent[metric.agent_name] = metric

    now = timezone.now()
    # Dashboard status window for online/offline host counts.
    # Default is 120 seconds so stopped agents flip offline quickly.
    try:
        online_window_sec = int(
            getattr(settings, "DASHBOARD_ONLINE_WINDOW_SEC", 0)
            or os.getenv("DASHBOARD_ONLINE_WINDOW_SEC", "120")
        )
    except Exception:
        online_window_sec = 120
    agent_overview = []
    online_count = 0
    offline_count = 0
    for agent in agents_qs:
        hb = agent.last_heartbeat
        latest = latest_by_agent.get(agent.agent_name)
        metric_ts = getattr(latest, "timestamp", None)
        freshness_ts = hb
        if metric_ts and (not freshness_ts or metric_ts > freshness_ts):
            freshness_ts = metric_ts
        status = "Offline"
        is_online = False
        offline_since = None
        offline_duration = "00:00:00"
        last_seen_uptime = int(agent.last_seen_uptime or 0)
        if freshness_ts:
            delta = (now - freshness_ts).total_seconds()
            if delta <= max(online_window_sec, 60):
                status = "Online"
                is_online = True
            else:
                offline_since = freshness_ts
                offline_duration = format_seconds(delta)

        if status_filter and status_filter != status.lower():
            continue

        if is_online:
            online_count += 1
        else:
            offline_count += 1

        if not latest:
            latest_system = SystemMetric.objects.filter(agent=agent).order_by("-timestamp").first()
            host_cpu_val = float(getattr(latest_system, "cpu_percent", 0) or 0)
            host_mem_val = float(getattr(latest_system, "memory_percent", 0) or 0)
        else:
            host_cpu_val = float(getattr(latest, "host_cpu", 0) or 0)
            host_mem_val = float(getattr(latest, "host_memory", 0) or 0)
        latest_instance = InstanceMetric.objects.filter(agent=agent).order_by('-timestamp').first()
        if instance_type_filter and latest_instance and latest_instance.instance_type != instance_type_filter:
            continue
        if instance_type_filter and not latest_instance:
            continue
        agent_overview.append({
            "agent_name": agent.agent_name,
            "db_type": agent.db_type,
            "hostname": agent.hostname,
            "ip_address": agent.ip_address,
            "os_type": agent.os_type,
            "agent_version": agent.agent_version,
            "environment": agent.environment,
            "last_heartbeat": hb,
            "status": status,
            "is_online": is_online,
            "offline_since": offline_since,
            "offline_seconds": int((now - hb).total_seconds()) if hb else 0,
            "offline_duration": offline_duration,
            "current_uptime": format_seconds(last_seen_uptime),
            "db_cpu": latest.db_cpu if latest else 0,
            "host_cpu": host_cpu_val,
            "host_memory": host_mem_val,
            "active_sessions": latest.active_sessions if latest else 0,
            "instance_type": latest_instance.instance_type if latest_instance else "",
            "action_url": f"/monitor/agent/{quote(str(agent.agent_name), safe='')}/",
        })

    # Agent list
    agent_list = [a["agent_name"] for a in agent_overview]
    
    # Get statistics
    stats = metrics.aggregate(
        avg_cpu=Avg('db_cpu'),
        max_cpu=Max('db_cpu'),
        min_cpu=Min('db_cpu'),
        avg_sessions=Avg('active_sessions'),
        max_sessions=Max('active_sessions'),
        avg_host_cpu=Avg('host_cpu'),
        max_host_cpu=Max('host_cpu'),
        avg_host_memory=Avg('host_memory'),
        max_host_memory=Max('host_memory'),
    )
    
    # Fleet trend chart data: aggregate by minute across all agents
    minute_buckets = defaultdict(lambda: {
        'db_cpu': [],
        'host_cpu': [],
        'active_sessions': [],
        'host_memory': [],
    })
    for m in metrics[:500]:
        minute_key = m.timestamp.replace(second=0, microsecond=0)
        minute_buckets[minute_key]['db_cpu'].append(m.db_cpu)
        minute_buckets[minute_key]['host_cpu'].append(m.host_cpu)
        minute_buckets[minute_key]['active_sessions'].append(m.active_sessions)
        minute_buckets[minute_key]['host_memory'].append(m.host_memory)

    sorted_minutes = sorted(minute_buckets.keys())[-30:]
    chart_timestamps = [local_label(m, '%H:%M') for m in sorted_minutes]
    chart_data = {
        'timestamps': chart_timestamps,
        'db_cpu': [
            sum(minute_buckets[m]['db_cpu']) / len(minute_buckets[m]['db_cpu'])
            for m in sorted_minutes
        ],
        'host_cpu': [
            sum(minute_buckets[m]['host_cpu']) / len(minute_buckets[m]['host_cpu'])
            for m in sorted_minutes
        ],
        'active_sessions': [
            sum(minute_buckets[m]['active_sessions']) / len(minute_buckets[m]['active_sessions'])
            for m in sorted_minutes
        ],
        'host_memory': [
            sum(minute_buckets[m]['host_memory']) / len(minute_buckets[m]['host_memory'])
            for m in sorted_minutes
        ],
    }
    
    # Get issues
    issues = get_issues(metrics)
    
    # Per-agent summary and fleet health counts
    agent_summary = {}
    health_counts = {'healthy': 0, 'warning': 0, 'critical': 0}
    for agent_name, latest in latest_by_agent.items():
        status, color = get_health_status(latest.db_cpu, latest.host_cpu, latest.host_memory, latest.active_sessions)
        health_counts[status] += 1
        agent_summary[agent_name] = {
            'status': status,
            'color': color,
            'db_cpu': latest.db_cpu,
            'host_cpu': latest.host_cpu,
            'sessions': latest.active_sessions,
            'memory': latest.host_memory,
            'timestamp': latest.timestamp,
        }

    # Latest agent comparison chart
    comparison_agents = sorted(
        latest_by_agent.values(),
        key=lambda m: m.db_cpu,
        reverse=True
    )
    comparison_data = {
        'agents': [m.agent_name for m in comparison_agents],
        'db_cpu': [m.db_cpu for m in comparison_agents],
        'host_cpu': [m.host_cpu for m in comparison_agents],
    }
    
    infra_agents = []
    infra_source_qs = agents_qs.filter(infra_monitoring_enabled=True)
    if not infra_source_qs.exists():
        infra_source_qs = Agent.objects.filter(infra_monitoring_enabled=True, agent_name__in=accessible_names).order_by("agent_name")
    registered_targets_by_agent = defaultdict(set)
    for rt in RegisteredInfraTarget.objects.filter(is_active=True).values("agent_id", "target_type", "target_name", "target_subtype"):
        key = (
            rt["target_type"],
            str(rt["target_name"] or "").strip().lower(),
            str(rt["target_subtype"] or "").strip().lower(),
        )
        registered_targets_by_agent[rt["agent_id"]].add(key)

    for agent in infra_source_qs:
        hb = agent.last_heartbeat
        is_online = bool(hb and (now - hb).total_seconds() <= 120)
        reg_set = registered_targets_by_agent.get(agent.id, set())
        components = _build_agent_infra_components(agent, reg_set=reg_set)
        databases = components["databases"]
        applications = components["applications"]
        services = components["services"]

        issue_count = Incident.objects.filter(agent=agent, is_active=True).count()
        infra_agents.append({
            "agent_name": agent.agent_name,
            "is_online": is_online,
            "status": "Online" if is_online else "Offline",
            "issue_count": issue_count,
            "database_count": len(databases),
            "application_count": len(applications),
            "service_count": len(services),
            "applications": applications[:12],
            "databases": databases[:12],
            "services": services[:15],
        })

    oracle_monitor_agent = (
        Agent.objects
        .filter(db_type="Oracle", infra_monitoring_enabled=True, agent_name__in=accessible_names)
        .order_by("-last_heartbeat", "agent_name")
        .first()
    )
    oracle_monitor_url = (
        f"/monitor/agent/{oracle_monitor_agent.agent_name}/"
        if oracle_monitor_agent
        else "/monitor/dashboard/?instance_type=Oracle"
    )
    external_critical_count = _external_agent_monitoring_critical_count()
    if external_critical_count is None:
        agent_monitoring_critical_count = int(request.session.get("agent_monitoring_critical_count_cache", 0) or 0)
    else:
        agent_monitoring_critical_count = int(external_critical_count)
        request.session["agent_monitoring_critical_count_cache"] = agent_monitoring_critical_count

    external_status_summary = _external_agent_monitoring_status_summary()
    top_cpu_hosts = []
    top_memory_hosts = []
    external_security_rows = None
    # Host overview must come only from external API telemetry.
    # Do not fallback to local DB-agent rows.
    display_total_agents = 0
    display_online_count = 0
    display_offline_count = 0
    host_overview_rows = []
    if external_status_summary:
        display_total_agents = int(external_status_summary.get("total") or 0)
        display_online_count = int(external_status_summary.get("online") or 0)
        display_offline_count = int(external_status_summary.get("offline") or 0)
        host_overview_rows = list(external_status_summary.get("rows") or [])
        if host_overview_rows:
            top_cpu_hosts = sorted(
                host_overview_rows,
                key=lambda x: float(x.get("host_cpu") or 0.0),
                reverse=True,
            )[:5]
            top_memory_hosts = sorted(
                host_overview_rows,
                key=lambda x: float(x.get("host_memory") or 0.0),
                reverse=True,
            )[:5]
        status_map = external_status_summary.get("status_map") or {}
        if isinstance(status_map, dict):
            for row in agent_overview:
                key_candidates = [
                    str(row.get("hostname") or "").strip().lower(),
                    str(row.get("agent_name") or "").strip().lower(),
                ]
                mapped = ""
                for k in key_candidates:
                    if k and k in status_map:
                        mapped = str(status_map.get(k) or "").strip().lower()
                        break
                if mapped == "online":
                    row["is_online"] = True
                    row["status"] = "Online"
                elif mapped == "offline":
                    row["is_online"] = False
                    row["status"] = "Offline"
    if host_overview_rows:
        external_security_rows = _external_agent_hardening_failed_summary(host_overview_rows)

    # Host and database are different entities:
    # - Host overview is agent-based.
    # - Database overview is based on registered database targets.
    host_type_counts = {}
    db_type_status = defaultdict(lambda: {"online": 0, "offline": 0, "total": 0})
    online_by_agent = {str(r.get("agent_name") or ""): bool(r.get("is_online")) for r in agent_overview}
    db_targets_qs = RegisteredInfraTarget.objects.filter(
        is_active=True,
        target_type="database",
        agent__agent_name__in=agent_name_scope,
    ).values("agent__agent_name", "target_subtype", "target_name")
    for row in db_targets_qs:
        db_type = str(row.get("target_subtype") or row.get("target_name") or "Database").strip() or "Database"
        is_online = bool(online_by_agent.get(str(row.get("agent__agent_name") or ""), False))
        db_type_status[db_type]["total"] += 1
        if is_online:
            db_type_status[db_type]["online"] += 1
        else:
            db_type_status[db_type]["offline"] += 1

    # Fallback when no registered database targets are present.
    if not db_type_status:
        for row in agent_overview:
            db_type = str(row.get("db_type") or "Database")
            is_online = bool(row.get("is_online"))
            db_type_status[db_type]["total"] += 1
            if is_online:
                db_type_status[db_type]["online"] += 1
            else:
                db_type_status[db_type]["offline"] += 1

    db_status_rows = [
        {
            "db_type": dbt,
            "total": vals["total"],
            "online": vals["online"],
            "offline": vals["offline"],
            "status": "Healthy" if vals["offline"] == 0 and vals["total"] > 0 else ("Watch" if vals["online"] > 0 else "Down"),
        }
        for dbt, vals in sorted(db_type_status.items(), key=lambda kv: (-kv[1]["total"], kv[0]))
    ]

    db_instance_rows = []

    # Database Overview should show only real database agents
    # (same intent as databases page), not infra/host/service targets.
    for row in agent_overview:
        agent_name = str(row.get("agent_name") or "").strip()
        if not agent_name:
            continue
        db_type_value = str(row.get("db_type") or "").strip()
        if not db_type_value or db_type_value.lower() == "other":
            continue
        db_instance_rows.append({
            "db_name": agent_name,
            "agent_name": agent_name,
            "db_type": db_type_value,
            "status": "Online" if bool(row.get("is_online")) else "Offline",
            "db_cpu": float(row.get("db_cpu") or 0.0),
            "memory": float(row.get("host_memory") or 0.0),
            "action_url": str(row.get("action_url") or f"/monitor/agent/{quote(agent_name, safe='')}/"),
        })

    def _conn_status_oracle(conn):
        try:
            import oracledb
            kwargs = {
                "host": conn.host,
                "port": int(conn.port or 1521),
                "user": conn.username or None,
                "password": conn.password or None,
                "timeout": 4,
            }
            if conn.service_name:
                kwargs["service_name"] = conn.service_name
            elif conn.sid:
                kwargs["sid"] = conn.sid
            dbc = oracledb.connect(**kwargs)
            dbc.close()
            return "Online"
        except Exception:
            return "Offline"

    def _conn_status_postgres(conn):
        try:
            import psycopg2
            kwargs = {
                "host": conn.host,
                "port": int(conn.port or 5432),
                "dbname": conn.database or "postgres",
                "connect_timeout": 4,
            }
            if conn.username:
                kwargs["user"] = conn.username
            if conn.password:
                kwargs["password"] = conn.password
            if conn.sslmode:
                kwargs["sslmode"] = conn.sslmode
            dbc = psycopg2.connect(**kwargs)
            db_cpu = 0.0
            memory_pct = 0.0
            try:
                cur = dbc.cursor()
                cur.execute(
                    """
                    SELECT
                        COALESCE(SUM(CASE WHEN state = 'active' THEN 1 ELSE 0 END), 0) AS active_count,
                        COUNT(*) AS total_count
                    FROM pg_stat_activity
                    """
                )
                row = cur.fetchone() or (0, 0)
                active_count = float(row[0] or 0.0)
                total_count = float(row[1] or 0.0)
                if total_count > 0:
                    db_cpu = min(100.0, (active_count / total_count) * 100.0)

                cur.execute("SELECT setting FROM pg_settings WHERE name='max_connections'")
                max_conn_row = cur.fetchone()
                max_connections = float(max_conn_row[0]) if max_conn_row and max_conn_row[0] is not None else 0.0
                cur.execute("SELECT COUNT(*) FROM pg_stat_activity")
                cur_conn_row = cur.fetchone()
                current_connections = float(cur_conn_row[0]) if cur_conn_row and cur_conn_row[0] is not None else 0.0
                if max_connections > 0:
                    memory_pct = min(100.0, (current_connections / max_connections) * 100.0)
                cur.close()
            except Exception:
                db_cpu = 0.0
                memory_pct = 0.0
            dbc.close()
            return "Online", db_cpu, memory_pct
        except Exception:
            return "Offline", 0.0, 0.0

    def _conn_status_mysql(conn):
        try:
            import mysql.connector
            dbc = mysql.connector.connect(
                host=conn.host,
                port=int(conn.port or 3306),
                database=(conn.database or None),
                user=(conn.username or None),
                password=(conn.password or None),
                connection_timeout=4,
            )
            dbc.close()
            return "Online"
        except Exception:
            return "Offline"

    def _conn_status_mongo(conn):
        try:
            from pymongo import MongoClient
            protocol = str(conn.protocol or "mongodb://").strip() or "mongodb://"
            uri = protocol
            if conn.username or conn.password:
                uri += f"{urllib.parse.quote_plus(conn.username or '')}:{urllib.parse.quote_plus(conn.password or '')}@"
            uri += str(conn.host or "").strip()
            if protocol == "mongodb://":
                uri += f":{int(conn.port or 27017)}"
            uri += "/"
            if conn.database:
                uri += urllib.parse.quote_plus(conn.database)
            params = []
            if conn.auth_source:
                params.append(f"authSource={urllib.parse.quote_plus(conn.auth_source)}")
            if params:
                uri += "?" + "&".join(params)
            timeout_ms = int(os.getenv("ACTMON_MONGO_SERVER_SELECTION_TIMEOUT_MS", "10000"))
            connect_timeout_ms = int(os.getenv("ACTMON_MONGO_CONNECT_TIMEOUT_MS", "10000"))
            socket_timeout_ms = int(os.getenv("ACTMON_MONGO_SOCKET_TIMEOUT_MS", "15000"))
            if protocol == "mongodb+srv://" and "tls=" not in uri.lower():
                uri += ("&" if "?" in uri else "?") + "tls=true"
            client = MongoClient(
                uri,
                serverSelectionTimeoutMS=timeout_ms,
                connectTimeoutMS=connect_timeout_ms,
                socketTimeoutMS=socket_timeout_ms,
                retryWrites=True,
            )
            client.admin.command("ping")
            try:
                client.close()
            except Exception:
                pass
            return "Online"
        except Exception:
            return "Offline"

    def _conn_status_clickhouse(conn):
        def _derive_metrics_from_pairs(pairs):
            metrics = {str(k): float(v or 0.0) for k, v in (pairs or [])}
            running_queries = float(metrics.get("Query") or 0.0)
            memory_tracking = float(metrics.get("MemoryTracking") or 0.0)
            os_memory_total = float(metrics.get("OSMemoryTotal") or 0.0)
            max_threads = float(metrics.get("MaxThreads") or 0.0)
            db_cpu_pct = 0.0
            memory_pct = 0.0
            if max_threads > 0:
                db_cpu_pct = min(100.0, (running_queries / max_threads) * 100.0)
            elif running_queries > 0:
                db_cpu_pct = min(100.0, running_queries * 10.0)
            if os_memory_total > 0:
                memory_pct = min(100.0, (memory_tracking / os_memory_total) * 100.0)
            return float(db_cpu_pct), float(memory_pct)

        protocol = str(conn.protocol or "native").strip().lower()
        preferred_port = int(conn.port or (8123 if protocol == "http" else 9000))
        candidates = [(protocol, preferred_port)]
        if protocol == "http":
            candidates.append(("native", 9000))
        else:
            candidates.append(("http", 8123))

        for mode, port in candidates:
            try:
                if mode == "http":
                    import clickhouse_connect
                    client = clickhouse_connect.get_client(
                        host=conn.host,
                        port=port,
                        username=conn.username or "default",
                        password=conn.password or "",
                        database=conn.database or "default",
                        connect_timeout=4,
                        send_receive_timeout=8,
                    )
                    client.query("SELECT 1")
                    pairs = []
                    try:
                        r1 = client.query("""
                            SELECT metric, value
                            FROM system.metrics
                            WHERE metric IN ('Query')
                        """)
                        r2 = client.query("""
                            SELECT metric, value
                            FROM system.asynchronous_metrics
                            WHERE metric IN ('MemoryTracking', 'OSMemoryTotal')
                        """)
                        r3 = client.query("""
                            SELECT 'MaxThreads' AS metric, toFloat64(value) AS value
                            FROM system.settings
                            WHERE name='max_threads'
                        """)
                        pairs = (r1.result_rows or []) + (r2.result_rows or []) + (r3.result_rows or [])
                    except Exception:
                        pairs = []
                    try:
                        client.close()
                    except Exception:
                        pass
                    db_cpu_pct, memory_pct = _derive_metrics_from_pairs(pairs)
                    return "Online", db_cpu_pct, memory_pct
                from clickhouse_driver import Client
                client = Client(
                    host=conn.host,
                    port=port,
                    user=conn.username or "default",
                    password=conn.password or "",
                    database=conn.database or "default",
                    connect_timeout=4,
                    send_receive_timeout=4,
                )
                client.execute("SELECT 1")
                pairs = []
                try:
                    q1 = client.execute("""
                        SELECT metric, value
                        FROM system.metrics
                        WHERE metric IN ('Query')
                    """)
                    q2 = client.execute("""
                        SELECT metric, value
                        FROM system.asynchronous_metrics
                        WHERE metric IN ('MemoryTracking', 'OSMemoryTotal')
                    """)
                    q3 = client.execute("""
                        SELECT 'MaxThreads' AS metric, toFloat64(value) AS value
                        FROM system.settings
                        WHERE name='max_threads'
                    """)
                    pairs = (q1 or []) + (q2 or []) + (q3 or [])
                except Exception:
                    pairs = []
                try:
                    client.disconnect()
                except Exception:
                    pass
                db_cpu_pct, memory_pct = _derive_metrics_from_pairs(pairs)
                return "Online", db_cpu_pct, memory_pct
            except Exception:
                continue
        return "Offline", 0.0, 0.0

    existing_keys = {str(r.get("db_name") or "").strip().lower() for r in db_instance_rows}
    for conn in OracleConnection.objects.all().order_by("name"):
        key = str(conn.name or "").strip().lower()
        if key and key in existing_keys:
            continue
        existing_keys.add(key)
        db_instance_rows.append({
            "db_name": conn.name,
            "agent_name": "",
            "db_type": "Oracle",
            "status": _conn_status_oracle(conn),
            "db_cpu": 0.0,
            "memory": 0.0,
            "action_url": f"/monitor/oracle/dashboard/{conn.id}/",
        })
    for conn in PostgresConnection.objects.all().order_by("name"):
        key = str(conn.name or "").strip().lower()
        if key and key in existing_keys:
            continue
        existing_keys.add(key)
        pg_status, pg_cpu, pg_memory = _conn_status_postgres(conn)
        db_instance_rows.append({
            "db_name": conn.name,
            "agent_name": "",
            "db_type": "PostgreSQL",
            "status": pg_status,
            "db_cpu": float(pg_cpu or 0.0),
            "memory": float(pg_memory or 0.0),
            "action_url": f"/monitor/postgres/dashboard/{conn.id}/",
        })
    for conn in MySQLConnection.objects.all().order_by("name"):
        key = str(conn.name or "").strip().lower()
        if key and key in existing_keys:
            continue
        existing_keys.add(key)
        db_instance_rows.append({
            "db_name": conn.name,
            "agent_name": "",
            "db_type": "MySQL",
            "status": _conn_status_mysql(conn),
            "db_cpu": 0.0,
            "memory": 0.0,
            "action_url": f"/monitor/mysql/dashboard/{conn.id}/",
        })
    for conn in MongoConnection.objects.all().order_by("name"):
        key = str(conn.name or "").strip().lower()
        if key and key in existing_keys:
            continue
        existing_keys.add(key)
        db_instance_rows.append({
            "db_name": conn.name,
            "agent_name": "",
            "db_type": "MongoDB",
            "status": _conn_status_mongo(conn),
            "db_cpu": 0.0,
            "memory": 0.0,
            "action_url": f"/monitor/mongo/dashboard/{conn.id}/",
        })
    for conn in ClickhouseConnection.objects.all().order_by("name"):
        key = str(conn.name or "").strip().lower()
        if key and key in existing_keys:
            continue
        existing_keys.add(key)
        ch_status, ch_cpu, ch_memory = _conn_status_clickhouse(conn)
        db_instance_rows.append({
            "db_name": conn.name,
            "agent_name": "",
            "db_type": "ClickHouse",
            "status": ch_status,
            "db_cpu": float(ch_cpu or 0.0),
            "memory": float(ch_memory or 0.0),
            "action_url": f"/monitor/clickhouse/dashboard/{conn.id}/",
        })

    db_total_count = len(db_instance_rows)
    db_online_count = sum(1 for r in db_instance_rows if r.get("status") == "Online")
    db_offline_count = sum(1 for r in db_instance_rows if r.get("status") == "Offline")

    def _db_problem_score(row):
        is_offline = str(row.get("status") or "").lower() == "offline"
        db_cpu_val = float(row.get("db_cpu") or 0.0)
        memory_val = float(row.get("memory") or 0.0)
        base = (db_cpu_val * 0.7) + (memory_val * 0.3)
        return base + (1000.0 if is_offline else 0.0)

    top_problematic_db_instances = sorted(
        db_instance_rows,
        key=lambda r: (-_db_problem_score(r), str(r.get("db_name") or "").lower()),
    )[:5]

    # Keep host CPU/memory leaders API-only; no local host rollup fallback.

    incident_counts = defaultdict(lambda: {"Critical": 0, "Warning": 0, "Info": 0})
    for row in (
        Incident.objects
        .filter(agent__agent_name__in=agent_name_scope, is_active=True)
        .values("agent__agent_name", "severity")
        .annotate(total=Count("id"))
    ):
        an = str(row.get("agent__agent_name") or "")
        sev = str(row.get("severity") or "Info")
        incident_counts[an][sev] = int(row.get("total") or 0)

    oracle_security_map = {}
    for snap in OracleDbSnapshot.objects.filter(agent_name__in=agent_name_scope).order_by("-timestamp"):
        if snap.agent_name not in oracle_security_map:
            oracle_security_map[snap.agent_name] = snap.security or {}

    sqlserver_security_map = {}
    for snap in SqlServerDbSnapshot.objects.filter(agent_name__in=agent_name_scope).order_by("-timestamp"):
        if snap.agent_name not in sqlserver_security_map:
            sqlserver_security_map[snap.agent_name] = snap.security or {}

    security_rollup = {}
    for row in agent_overview:
        agent_name = str(row.get("agent_name") or "")
        host_key = str(row.get("hostname") or agent_name).strip() or agent_name
        sec_payload = oracle_security_map.get(agent_name) or sqlserver_security_map.get(agent_name) or {}
        failed_login_24h = int(sec_payload.get("failed_login_24h") or sec_payload.get("failed_logins_24h") or 0)
        locked_accounts = int(sec_payload.get("locked_accounts") or 0)
        critical_inc = int(incident_counts[agent_name]["Critical"])
        warning_inc = int(incident_counts[agent_name]["Warning"])
        host_cpu_val = float(row.get("host_cpu") or 0.0)
        host_mem_val = float(row.get("host_memory") or 0.0)
        is_online = bool(row.get("is_online"))

        if host_key not in security_rollup:
            security_rollup[host_key] = {
                "agent_name": host_key,
                "host": host_key,
                "is_online_any": is_online,
                "host_cpu": host_cpu_val,
                "host_memory": host_mem_val,
                "critical_incidents": critical_inc,
                "warning_incidents": warning_inc,
                "failed_login_24h": failed_login_24h,
                "locked_accounts": locked_accounts,
                "action_url": str(row.get("action_url") or f"/monitor/agent/{quote(agent_name, safe='')}/"),
            }
            continue

        rolled = security_rollup[host_key]
        rolled["is_online_any"] = bool(rolled["is_online_any"] or is_online)
        rolled["host_cpu"] = max(float(rolled["host_cpu"]), host_cpu_val)
        rolled["host_memory"] = max(float(rolled["host_memory"]), host_mem_val)
        rolled["critical_incidents"] = int(rolled["critical_incidents"]) + critical_inc
        rolled["warning_incidents"] = int(rolled["warning_incidents"]) + warning_inc
        rolled["failed_login_24h"] = int(rolled["failed_login_24h"]) + failed_login_24h
        rolled["locked_accounts"] = int(rolled["locked_accounts"]) + locked_accounts

    security_rows = []
    for host_key, rolled in security_rollup.items():
        critical_inc = int(rolled.get("critical_incidents") or 0)
        warning_inc = int(rolled.get("warning_incidents") or 0)
        failed_login_24h = int(rolled.get("failed_login_24h") or 0)
        locked_accounts = int(rolled.get("locked_accounts") or 0)
        host_cpu_val = float(rolled.get("host_cpu") or 0.0)
        host_mem_val = float(rolled.get("host_memory") or 0.0)
        is_online = bool(rolled.get("is_online_any"))

        risk_score = 0
        reasons = []
        if critical_inc > 0:
            risk_score += critical_inc * 40
            reasons.append(f"{critical_inc} critical incidents")
        if warning_inc > 0:
            risk_score += warning_inc * 20
            reasons.append(f"{warning_inc} warning incidents")
        if failed_login_24h > 0:
            risk_score += min(failed_login_24h * 2, 30)
            reasons.append(f"{failed_login_24h} failed logins (24h)")
        if locked_accounts > 0:
            risk_score += locked_accounts * 10
            reasons.append(f"{locked_accounts} locked accounts")
        if not is_online:
            risk_score += 15
            reasons.append("host offline")
        if host_cpu_val >= 90:
            risk_score += 10
            reasons.append(f"high host CPU {host_cpu_val:.1f}%")
        if host_mem_val >= 90:
            risk_score += 10
            reasons.append(f"high memory {host_mem_val:.1f}%")

        security_rows.append({
            "agent_name": host_key,
            "host": rolled.get("host") or host_key,
            "status": "Online" if is_online else "Offline",
            "risk_score": risk_score,
            "critical_incidents": critical_inc,
            "warning_incidents": warning_inc,
            "failed_login_24h": failed_login_24h,
            "locked_accounts": locked_accounts,
            "action_url": rolled.get("action_url") or "#",
            "reasons": ", ".join(reasons) if reasons else "No active security indicators",
        })

    top_security_instances = sorted(security_rows, key=lambda x: x["risk_score"], reverse=True)[:5]
    if external_security_rows:
        top_security_instances = [
            {
                "agent_name": str(r.get("agent_name") or "-"),
                "status": str(r.get("status") or "Unknown"),
                "risk_score": int(r.get("failed_hardening_checks") or 0),
                "failed_hardening_checks": int(r.get("failed_hardening_checks") or 0),
                "reasons": (
                    ", ".join(r.get("failed_checks") or [])
                    if (r.get("failed_checks") or [])
                    else "No failed hardening checks"
                ),
                "action_url": str(r.get("action_url") or "#"),
            }
            for r in (external_security_rows[:5])
        ]

    # Registration-level counts (requested): Oracle tenancies + Azure/AWS accounts.
    oracle_instances = OracleTenancy.objects.filter(
        cloud_account_id__in=oracle_account_ids
    ).count()
    azure_instances = CloudAccount.objects.filter(
        provider="Azure",
        is_active=True,
        id__in=azure_account_ids,
    ).count()
    aws_instances = CloudAccount.objects.filter(
        provider="AWS",
        is_active=True,
        id__in=aws_account_ids,
    ).count()

    oracle_rate = float(
        os.getenv(
            "ACTMON_DASHBOARD_ORACLE_TENANCY_MONTH",
            os.getenv("ACTMON_DASHBOARD_ORACLE_INSTANCE_MONTH", "70"),
        )
    )
    azure_rate = float(
        os.getenv(
            "ACTMON_DASHBOARD_AZURE_ACCOUNT_MONTH",
            os.getenv("ACTMON_DASHBOARD_AZURE_INSTANCE_MONTH", "65"),
        )
    )
    aws_rate = float(
        os.getenv(
            "ACTMON_DASHBOARD_AWS_ACCOUNT_MONTH",
            os.getenv("ACTMON_DASHBOARD_AWS_INSTANCE_MONTH", "55"),
        )
    )

    oracle_monthly_cost = round(oracle_instances * oracle_rate, 2)
    oracle_cost_currency = "USD"
    oracle_cost_mode = "Estimated"
    oracle_cost_basis = "Estimated monthly model"
    if oracle_instances > 0:
        try:
            cost_window = _resolve_cost_window("last_30_days")
            tenancy_targets = list(
                OracleTenancy.objects
                .select_related("cloud_account")
                .filter(cloud_account_id__in=oracle_account_ids)
            )
            actual_period_total = 0.0
            success_count = 0
            for t in tenancy_targets:
                if not str(t.tenancy_ocid or "").strip():
                    continue
                try:
                    result = _fetch_oci_actual_cost_by_service(
                        t.cloud_account,
                        t.tenancy_ocid,
                        days=cost_window["days"],
                        start_utc=cost_window["start_utc"],
                        end_utc=cost_window["end_utc"],
                    )
                    actual_period_total += float(result.get("total") or 0.0)
                    oracle_cost_currency = str(result.get("currency") or oracle_cost_currency)
                    success_count += 1
                except Exception:
                    continue
            if success_count > 0:
                oracle_monthly_cost = (actual_period_total / max(float(cost_window["days"]), 1.0)) * 30.0
                oracle_cost_mode = "Actual"
                oracle_cost_basis = "OCI actual cost (last 30 days normalized to monthly run-rate)"
        except Exception:
            pass

    cloud_rows = [
        {
            "provider": "Oracle",
            "registered_instances": oracle_instances,
            "status": "Configured" if oracle_instances > 0 else "Not Registered",
            "estimated_cost": round(oracle_monthly_cost, 2),
            "cost_currency": oracle_cost_currency,
            "cost_mode": oracle_cost_mode,
            "cost_basis": oracle_cost_basis,
            "action_url": "/monitor/cloud/oracle/cost/",
        },
        {
            "provider": "Azure",
            "registered_instances": azure_instances,
            "status": "Configured" if azure_instances > 0 else "Not Registered",
            "estimated_cost": round(azure_instances * azure_rate, 2),
            "cost_currency": "USD",
            "cost_mode": "Estimated",
            "cost_basis": "Estimated monthly model",
            "action_url": "/monitor/cloud/azure/cost/",
        },
        {
            "provider": "AWS",
            "registered_instances": aws_instances,
            "status": "Configured" if aws_instances > 0 else "Not Registered",
            "estimated_cost": round(aws_instances * aws_rate, 2),
            "cost_currency": "USD",
            "cost_mode": "Estimated",
            "cost_basis": "Estimated monthly model",
            "action_url": "/monitor/cloud/aws/cost/",
        },
    ]

    # Normalize all provider costs to INR for a single comparable dashboard view.
    source_currencies = [str(r.get("cost_currency") or "USD").strip().upper() for r in cloud_rows]
    fx_payload = _get_live_inr_rates(source_currencies)
    fx_rates = fx_payload.get("rates") if isinstance(fx_payload, dict) else {}
    if not isinstance(fx_rates, dict):
        fx_rates = {}

    def _fx_to_inr(currency_code):
        code = str(currency_code or "USD").strip().upper()
        try:
            return float(fx_rates.get(code) or fx_rates.get("USD") or 83.0)
        except Exception:
            return 83.0

    for row in cloud_rows:
        src_curr = str(row.get("cost_currency") or "USD").strip().upper()
        src_amount = float(row.get("estimated_cost") or 0.0)
        fx_rate = _fx_to_inr(src_curr)
        row["cost_inr"] = round(src_amount * fx_rate, 2)
        row["cost_inr_source_currency"] = src_curr
        row["cost_inr_fx"] = fx_rate

    cloud_cost_chart_labels = [r["provider"] for r in cloud_rows]
    cloud_cost_chart_values = [float(r.get("cost_inr") or 0.0) for r in cloud_rows]
    fx_source = str(fx_payload.get("source") or "fallback")
    if fx_source == "live":
        cloud_cost_chart_note = "All cloud costs shown in INR using live FX rates."
    elif fx_source == "live-cache":
        cloud_cost_chart_note = "All cloud costs shown in INR using cached live FX rates."
    else:
        cloud_cost_chart_note = "All cloud costs shown in INR using fallback FX rates."

    dashboard_charts = {
        "host_type": {
            "labels": [],
            "values": [],
        },
        "host_status": {
            "labels": ["Online", "Offline"],
            "values": [display_online_count, display_offline_count],
        },
        "db_type_status": {
            "labels": [r["db_type"] for r in db_status_rows],
            "online": [r["online"] for r in db_status_rows],
            "offline": [r["offline"] for r in db_status_rows],
        },
        "db_overview_status": {
            "labels": ["Online", "Offline"],
            "values": [db_online_count, db_offline_count],
        },
        "cloud_cost": {
            "labels": cloud_cost_chart_labels,
            "values": cloud_cost_chart_values,
        },
        "top_cpu": {
            "labels": [r["agent_name"] for r in top_cpu_hosts],
            "values": [float(r.get("host_cpu") or 0.0) for r in top_cpu_hosts],
        },
        "top_memory": {
            "labels": [r["agent_name"] for r in top_memory_hosts],
            "values": [float(r.get("host_memory") or 0.0) for r in top_memory_hosts],
        },
        "top_security": {
            "labels": [r["agent_name"] for r in top_security_instances],
            "values": [int(r.get("risk_score") or 0) for r in top_security_instances],
        },
    }

    context = {
        'user_display_name': user_display_name,
        'metrics': metrics[:10],
        'agent_overview': agent_overview,
        'online_count': display_online_count,
        'offline_count': display_offline_count,
        'agents': agent_list,
        'agent_summary': agent_summary,
        'total_agents': display_total_agents,
        'health_counts': health_counts,
        'stats': stats,
        'chart_data': json.dumps(chart_data),
        'comparison_data': json.dumps(comparison_data),
        'issues': issues,
        'hours': hours,
        'selected_environment': env_filter,
        'selected_os_type': os_filter,
        'selected_status': status_filter,
        'selected_instance_type': instance_type_filter,
        'environment_options': ['Production', 'UAT', 'Development'],
            'os_type_options': sorted([x for x in Agent.objects.filter(agent_name__in=accessible_names).exclude(os_type='').values_list('os_type', flat=True).distinct()]),
        'instance_type_options': ['Oracle', 'MySQL', 'Application', 'Tomcat', 'Custom'],
        'time_options': [1, 6, 24, 7*24],
        'cloud_counts': {
            'oracle_accounts': CloudAccount.objects.filter(provider="Oracle", is_active=True).count(),
            'oracle_tenancies': OracleTenancy.objects.count(),
            'oracle_compartments': OracleCompartment.objects.count(),
            'oracle_resources': OracleResource.objects.count(),
            'azure_accounts': CloudAccount.objects.filter(provider="Azure", is_active=True).count(),
            'azure_resources': AzureResource.objects.count(),
            'aws_accounts': CloudAccount.objects.filter(provider="AWS", is_active=True).count(),
            'aws_resources': AwsResource.objects.count(),
        },
        'finops_rows': (
            [
                {
                    "provider": "Oracle",
                    "accounts": CloudAccount.objects.filter(provider="Oracle", is_active=True, id__in=oracle_account_ids).count(),
                    "resources": OracleResource.objects.filter(compartment__tenancy__cloud_account_id__in=oracle_account_ids).count(),
                    "monitor_url": oracle_monitor_url,
                    "register_url": "/monitor/cloud/oracle/register/",
                    "inventory_url": "/monitor/cloud/oracle/",
                    "cost_url": "/monitor/cloud/oracle/cost/",
                }
            ] if "Oracle" in accessible_providers else []
        ) + (
            [
                {
                    "provider": "Azure",
                    "accounts": CloudAccount.objects.filter(provider="Azure", is_active=True, id__in=azure_account_ids).count(),
                    "resources": AzureResource.objects.filter(cloud_account_id__in=azure_account_ids).count(),
                    "register_url": "/monitor/cloud/azure/register/",
                    "inventory_url": "/monitor/cloud/azure/",
                    "cost_url": "/monitor/cloud/azure/cost/",
                }
            ] if "Azure" in accessible_providers else []
        ) + (
            [
                {
                    "provider": "AWS",
                    "accounts": CloudAccount.objects.filter(provider="AWS", is_active=True, id__in=aws_account_ids).count(),
                    "resources": AwsResource.objects.filter(cloud_account_id__in=aws_account_ids).count(),
                    "register_url": "/monitor/cloud/aws/register/",
                    "inventory_url": "/monitor/cloud/aws/",
                    "cost_url": "/monitor/cloud/aws/cost/",
                }
            ] if "AWS" in accessible_providers else []
        ),
        'integration_rows': [
            {
                "name": "Web Notifications",
                "status": "Active",
                "metric": WebNotification.objects.filter(is_read=False).count(),
                "metric_label": "Unread",
                "url": "/monitor/notifications/",
            },
            {
                "name": "Incident Pipeline",
                "status": "Active",
                "metric": Incident.objects.filter(is_active=True).count(),
                "metric_label": "Open Incidents",
                "url": "/monitor/issues/",
            },
            {
                "name": "Agent Ingest API",
                "status": "Active",
                "metric": Agent.objects.filter(agent_name__in=accessible_names).count(),
                "metric_label": "Registered Agents",
                "url": "/monitor/dashboard/",
            },
        ],
        'compliance_rows': [
            {
                "control": "Critical Exposure",
                "value": health_counts.get("critical", 0),
                "status": "Needs Action" if health_counts.get("critical", 0) > 0 else "Good",
                "url": f"/monitor/dashboard/status/critical/?hours={hours}",
            },
            {
                "control": "Warning Exposure",
                "value": health_counts.get("warning", 0),
                "status": "Watch" if health_counts.get("warning", 0) > 0 else "Good",
                "url": f"/monitor/dashboard/status/warning/?hours={hours}",
            },
            {
                "control": "Offline Agents",
                "value": offline_count,
                "status": "Needs Action" if offline_count > 0 else "Good",
                "url": "/monitor/dashboard/?status=offline",
            },
        ],
        'infra_agents': infra_agents,
        'registered_target_count': RegisteredInfraTarget.objects.filter(is_active=True).count(),
        'show_no_instance_access_message': (current_role != "Admin" and len(accessible_names) == 0),
        'show_no_agent_data_message': (len(agent_overview) == 0),
        'can_manage_users': (current_role == "Admin"),
        'agent_monitoring_critical_count': int(agent_monitoring_critical_count or 0),
        'host_type_counts': dict(host_type_counts),
        'db_status_rows': db_status_rows,
        'db_total_count': db_total_count,
        'db_online_count': db_online_count,
        'db_offline_count': db_offline_count,
        'top_problematic_db_instances': top_problematic_db_instances,
        'cloud_rows': cloud_rows,
        'cloud_cost_chart_note': cloud_cost_chart_note,
        'top_cpu_hosts': top_cpu_hosts,
        'top_memory_hosts': top_memory_hosts,
        'top_security_instances': top_security_instances,
        'dashboard_charts': json.dumps(dashboard_charts),
        'host_overview_rows': host_overview_rows[:10],
    }
    
    return render(request, 'dashboard.html', context)


@login_required(login_url='login')
@role_required(["Admin", "Operator", "Viewer"])
def database_register(request):
    from .models import MongoConnection, PostgresConnection, ClickhouseConnection, MySQLConnection, OracleConnection
    from urllib.parse import urlparse, parse_qs

    def _to_int(value, default_value):
        try:
            return int(str(value).strip())
        except Exception:
            return default_value

    def _host_and_port_from_netloc(netloc):
        host_port = str(netloc or "").strip()
        if "@" in host_port:
            host_port = host_port.split("@", 1)[1]
        host_port = host_port.split(",", 1)[0].strip()
        if not host_port:
            return "", None
        if ":" in host_port and host_port.count(":") == 1:
            h, p = host_port.rsplit(":", 1)
            return h.strip(), _to_int(p, None)
        return host_port, None

    def _parse_uri(raw_uri, allowed_schemes):
        uri = str(raw_uri or "").strip()
        if not uri:
            raise ValueError("Connection URI is required.")
        parsed = urlparse(uri)
        scheme = str(parsed.scheme or "").strip().lower()
        if scheme not in allowed_schemes:
            raise ValueError(f"Unsupported URI scheme '{scheme}'. Allowed: {', '.join(sorted(allowed_schemes))}.")
        host = parsed.hostname or ""
        port = parsed.port
        if not host:
            host, parsed_port = _host_and_port_from_netloc(parsed.netloc)
            if port is None:
                port = parsed_port
        return parsed, host, port

    def _parse_oracle_tns_descriptor(raw_tns):
        raw = str(raw_tns or "").strip()
        if not raw:
            return {}
        normalized = " ".join(raw.split())

        def _match(pattern):
            m = re.search(pattern, normalized, flags=re.IGNORECASE)
            return (m.group(1).strip() if m else "")

        parsed = {
            "host": _match(r"HOST\s*=\s*([^)]+)"),
            "port": _match(r"PORT\s*=\s*([0-9]+)"),
            "service_name": _match(r"SERVICE_NAME\s*=\s*([^)]+)"),
            "sid": _match(r"\bSID\s*=\s*([^)]+)"),
        }
        return {k: v for k, v in parsed.items() if v}

    context = {
        "error": "",
        "success": "",
        "selected_db_type": "Oracle",
        "selected_registration_mode": "standard",
        "form_data": {},
    }

    if request.method == "POST":
        db_type = str(request.POST.get("db_type", "Oracle") or "Oracle").strip()
        registration_mode = str(request.POST.get("registration_mode", "standard") or "standard").strip().lower()
        name = str(request.POST.get("name", "") or "").strip()
        context["selected_db_type"] = db_type
        context["selected_registration_mode"] = registration_mode
        context["form_data"] = {k: v for k, v in request.POST.items()}

        if not name:
            context["error"] = "Connection name is required."
            return render(request, "database_register.html", context)

        try:
            if db_type in {"Oracle", "OracleADW"}:
                username = str(request.POST.get("username", "") or "").strip()
                password = str(request.POST.get("password", "") or "").strip()
                host = ""
                port = 1521
                service_name = ""
                sid = ""
                if registration_mode == "tns":
                    tns_descriptor = str(request.POST.get("tns_descriptor", "") or "").strip()
                    parsed = _parse_oracle_tns_descriptor(tns_descriptor)
                    host = parsed.get("host", "")
                    port = _to_int(parsed.get("port", 1521), 1521)
                    service_name = parsed.get("service_name", "")
                    sid = parsed.get("sid", "")
                elif registration_mode == "ezconnect":
                    ez = str(request.POST.get("oracle_connect_string", "") or "").strip().lstrip("/")
                    m = re.match(r"^(?P<host>[^:/]+)(?::(?P<port>[0-9]+))?(?:/(?P<svc>[^/?]+))?", ez)
                    if not m:
                        raise ValueError("Invalid Oracle EZ Connect string. Example: db-host:1521/ORCLPDB1")
                    host = str(m.group("host") or "").strip()
                    port = _to_int(m.group("port") or "1521", 1521)
                    service_name = str(m.group("svc") or "").strip()
                    sid = str(request.POST.get("sid", "") or "").strip()
                else:
                    host = str(request.POST.get("host", "") or "").strip()
                    port = _to_int(request.POST.get("port", "1521"), 1521)
                    service_name = str(request.POST.get("service_name", "") or "").strip()
                    sid = str(request.POST.get("sid", "") or "").strip()
                if not host:
                    raise ValueError("Oracle host is required.")
                if not service_name and not sid:
                    raise ValueError("Provide Oracle service name or SID.")
                OracleConnection.objects.create(
                    name=name, host=host, port=port, service_name=service_name, sid=sid,
                    username=username, password=password
                )
            elif db_type == "PostgreSQL":
                host = str(request.POST.get("host", "") or "").strip()
                port = _to_int(request.POST.get("port", "5432"), 5432)
                database_name = str(request.POST.get("database", "postgres") or "postgres").strip() or "postgres"
                username = str(request.POST.get("username", "") or "").strip()
                password = str(request.POST.get("password", "") or "").strip()
                sslmode = str(request.POST.get("sslmode", "") or "").strip()
                if registration_mode == "uri":
                    parsed, parsed_host, parsed_port = _parse_uri(
                        request.POST.get("connection_uri", ""),
                        {"postgres", "postgresql"},
                    )
                    host = parsed_host
                    port = int(parsed_port or 5432)
                    database_name = (parsed.path or "").strip("/").strip() or "postgres"
                    if parsed.username:
                        username = parsed.username
                    if parsed.password:
                        password = parsed.password
                    query = parse_qs(parsed.query or "")
                    if query.get("sslmode"):
                        sslmode = str(query["sslmode"][0] or "").strip()
                if not host:
                    raise ValueError("PostgreSQL host is required.")
                PostgresConnection.objects.create(
                    name=name,
                    host=host,
                    port=port,
                    database=database_name,
                    username=username,
                    password=password,
                    sslmode=sslmode,
                )
            elif db_type == "MySQL":
                host = str(request.POST.get("host", "") or "").strip()
                port = _to_int(request.POST.get("port", "3306"), 3306)
                database_name = str(request.POST.get("database", "") or "").strip()
                username = str(request.POST.get("username", "") or "").strip()
                password = str(request.POST.get("password", "") or "").strip()
                if registration_mode == "uri":
                    parsed, parsed_host, parsed_port = _parse_uri(
                        request.POST.get("connection_uri", ""),
                        {"mysql", "mysql+pymysql"},
                    )
                    host = parsed_host
                    port = int(parsed_port or 3306)
                    database_name = (parsed.path or "").strip("/").strip()
                    if parsed.username:
                        username = parsed.username
                    if parsed.password:
                        password = parsed.password
                if not host:
                    raise ValueError("MySQL host is required.")
                MySQLConnection.objects.create(
                    name=name,
                    host=host,
                    port=port,
                    database=database_name,
                    username=username,
                    password=password,
                )
            elif db_type == "MongoDB":
                host = str(request.POST.get("host", "") or "").strip()
                port = _to_int(request.POST.get("port", "27017"), 27017)
                protocol = str(request.POST.get("mongo_protocol", "mongodb://") or "mongodb://").strip() or "mongodb://"
                database_name = str(request.POST.get("database", "") or "").strip()
                username = str(request.POST.get("username", "") or "").strip()
                password = str(request.POST.get("password", "") or "").strip()
                auth_source = str(request.POST.get("auth_source", "") or "").strip()
                if registration_mode == "uri":
                    parsed, parsed_host, parsed_port = _parse_uri(
                        request.POST.get("connection_uri", ""),
                        {"mongodb", "mongodb+srv"},
                    )
                    host = parsed_host
                    port = int(parsed_port or (27017 if parsed.scheme == "mongodb" else 27017))
                    protocol = f"{parsed.scheme}://"
                    database_name = (parsed.path or "").strip("/").strip()
                    if parsed.username:
                        username = parsed.username
                    if parsed.password:
                        password = parsed.password
                    query = parse_qs(parsed.query or "")
                    if query.get("authSource"):
                        auth_source = str(query["authSource"][0] or "").strip()
                if not host:
                    raise ValueError("MongoDB host is required.")
                MongoConnection.objects.create(
                    name=name,
                    protocol=protocol,
                    host=host,
                    port=port,
                    database=database_name,
                    username=username,
                    password=password,
                    auth_source=auth_source,
                )
            elif db_type == "ClickHouse":
                host = str(request.POST.get("host", "") or "").strip()
                protocol = str(request.POST.get("clickhouse_protocol", "native") or "native").strip().lower()
                if protocol not in {"native", "http"}:
                    protocol = "native"
                port = _to_int(request.POST.get("port", "9000"), 9000)
                database_name = str(request.POST.get("database", "default") or "default").strip() or "default"
                username = str(request.POST.get("username", "") or "").strip()
                password = str(request.POST.get("password", "") or "").strip()
                if registration_mode == "uri":
                    parsed, parsed_host, parsed_port = _parse_uri(
                        request.POST.get("connection_uri", ""),
                        {"clickhouse", "http", "https"},
                    )
                    host = parsed_host
                    if parsed.scheme in {"http", "https"}:
                        protocol = "http"
                    port = int(parsed_port or (8123 if protocol == "http" else 9000))
                    database_name = (parsed.path or "").strip("/").strip() or "default"
                    if parsed.username:
                        username = parsed.username
                    if parsed.password:
                        password = parsed.password
                    query = parse_qs(parsed.query or "")
                    if query.get("protocol"):
                        q_protocol = str(query["protocol"][0] or "").strip().lower()
                        if q_protocol in {"native", "http"}:
                            protocol = q_protocol
                if not host:
                    raise ValueError("ClickHouse host is required.")
                ClickhouseConnection.objects.create(
                    name=name,
                    host=host,
                    port=port,
                    database=database_name,
                    username=username,
                    password=password,
                    protocol=protocol,
                )
            else:
                raise ValueError("Unsupported database type.")
        except Exception as ex:
            context["error"] = str(ex)
            return render(request, "database_register.html", context)

        return redirect("/monitor/databases/?registered=1")

    return render(request, "database_register.html", context)


@login_required(login_url='login')
@role_required(["Admin", "Operator", "Viewer"])
def databases_overview(request):
    from .models import MongoConnection, PostgresConnection, ClickhouseConnection, MySQLConnection, OracleConnection
    import urllib.parse

    def _format_uptime_days(total_seconds):
        try:
            sec = int(float(total_seconds or 0))
        except Exception:
            sec = 0
        if sec < 0:
            sec = 0
        days = sec // 86400
        rem = sec % 86400
        hours = rem // 3600
        rem = rem % 3600
        minutes = rem // 60
        seconds = rem % 60
        return f"{days}d {hours:02d}:{minutes:02d}:{seconds:02d}"

    def _login_status_oracle(conn):
        try:
            import oracledb
            kwargs = {
                "host": conn.host,
                "port": int(conn.port or 1521),
                "user": conn.username or None,
                "password": conn.password or None,
                "timeout": 5,
            }
            service_name = str(conn.service_name or "").strip()
            sid = str(conn.sid or "").strip()
            if service_name:
                kwargs["service_name"] = service_name
            elif sid:
                kwargs["sid"] = sid
            db_conn = oracledb.connect(**kwargs)
            db_conn.close()
            return "Online"
        except Exception:
            return "Offline"

    def _login_status_postgres(conn):
        try:
            import psycopg2
            kwargs = {
                "host": conn.host,
                "port": int(conn.port or 5432),
                "dbname": conn.database or "postgres",
                "connect_timeout": 5,
            }
            if conn.username:
                kwargs["user"] = conn.username
            if conn.password:
                kwargs["password"] = conn.password
            if conn.sslmode:
                kwargs["sslmode"] = conn.sslmode
            db_conn = psycopg2.connect(**kwargs)
            uptime_text = "-"
            db_cpu = 0.0
            memory_pct = 0.0
            try:
                cur = db_conn.cursor()
                cur.execute("SELECT EXTRACT(EPOCH FROM (now() - pg_postmaster_start_time()))")
                row = cur.fetchone()
                if row and row[0] is not None:
                    uptime_text = _format_uptime_days(float(row[0]))
                try:
                    cur.execute(
                        """
                        SELECT
                            COALESCE(SUM(CASE WHEN state = 'active' THEN 1 ELSE 0 END), 0) AS active_count,
                            COUNT(*) AS total_count
                        FROM pg_stat_activity
                        """
                    )
                    r2 = cur.fetchone() or (0, 0)
                    active_count = float(r2[0] or 0.0)
                    total_count = float(r2[1] or 0.0)
                    if total_count > 0:
                        db_cpu = min(100.0, (active_count / total_count) * 100.0)
                except Exception:
                    db_cpu = 0.0
                try:
                    cur.execute("SELECT setting FROM pg_settings WHERE name='max_connections'")
                    max_conn_row = cur.fetchone()
                    max_connections = float(max_conn_row[0]) if max_conn_row and max_conn_row[0] is not None else 0.0
                    cur.execute("SELECT COUNT(*) FROM pg_stat_activity")
                    cur_conn_row = cur.fetchone()
                    current_connections = float(cur_conn_row[0]) if cur_conn_row and cur_conn_row[0] is not None else 0.0
                    if max_connections > 0:
                        memory_pct = min(100.0, (current_connections / max_connections) * 100.0)
                except Exception:
                    memory_pct = 0.0
                cur.close()
            except Exception:
                uptime_text = "-"
            db_conn.close()
            return "Online", uptime_text, db_cpu, memory_pct
        except Exception:
            return "Offline", "-", 0.0, 0.0

    def _login_status_mysql(conn):
        try:
            import mysql.connector
            db_conn = mysql.connector.connect(
                host=conn.host,
                port=int(conn.port or 3306),
                database=(conn.database or None),
                user=(conn.username or None),
                password=(conn.password or None),
                connection_timeout=5,
            )
            db_conn.close()
            return "Online"
        except Exception:
            return "Offline"

    def _login_status_mongo(conn):
        try:
            from pymongo import MongoClient
            protocol = str(conn.protocol or "mongodb://").strip() or "mongodb://"
            host = str(conn.host or "").strip()
            if not host:
                return "Offline"
            uri = protocol
            if conn.username or conn.password:
                user_enc = urllib.parse.quote_plus(conn.username or "")
                pass_enc = urllib.parse.quote_plus(conn.password or "")
                uri += f"{user_enc}:{pass_enc}@"
            uri += host
            if protocol == "mongodb://":
                uri += f":{int(conn.port or 27017)}"
            uri += "/"
            if conn.database:
                uri += urllib.parse.quote_plus(conn.database)
            params = []
            if conn.auth_source:
                params.append(f"authSource={urllib.parse.quote_plus(conn.auth_source)}")
            if params:
                uri += "?" + "&".join(params)
            timeout_ms = int(os.getenv("ACTMON_MONGO_SERVER_SELECTION_TIMEOUT_MS", "10000"))
            connect_timeout_ms = int(os.getenv("ACTMON_MONGO_CONNECT_TIMEOUT_MS", "10000"))
            socket_timeout_ms = int(os.getenv("ACTMON_MONGO_SOCKET_TIMEOUT_MS", "15000"))
            if protocol == "mongodb+srv://" and "tls=" not in uri.lower():
                uri += ("&" if "?" in uri else "?") + "tls=true"
            client = MongoClient(
                uri,
                serverSelectionTimeoutMS=timeout_ms,
                connectTimeoutMS=connect_timeout_ms,
                socketTimeoutMS=socket_timeout_ms,
                retryWrites=True,
            )
            client.admin.command("ping")
            try:
                client.close()
            except Exception:
                pass
            return "Online"
        except Exception:
            return "Offline"

    def _login_status_clickhouse(conn):
        def _derive_metrics_from_pairs(pairs):
            metrics = {str(k): float(v or 0.0) for k, v in (pairs or [])}
            running_queries = float(metrics.get("Query") or 0.0)
            memory_tracking = float(metrics.get("MemoryTracking") or 0.0)
            os_memory_total = float(metrics.get("OSMemoryTotal") or 0.0)
            max_threads = float(metrics.get("MaxThreads") or 0.0)
            db_cpu_pct = 0.0
            memory_pct = 0.0
            if max_threads > 0:
                db_cpu_pct = min(100.0, (running_queries / max_threads) * 100.0)
            elif running_queries > 0:
                db_cpu_pct = min(100.0, running_queries * 10.0)
            if os_memory_total > 0:
                memory_pct = min(100.0, (memory_tracking / os_memory_total) * 100.0)
            return float(db_cpu_pct), float(memory_pct)

        protocol = str(conn.protocol or "native").strip().lower()
        preferred_port = int(conn.port or (8123 if protocol == "http" else 9000))
        candidates = [(protocol, preferred_port)]
        if protocol == "http":
            candidates.append(("native", 9000))
        else:
            candidates.append(("http", 8123))

        for mode, port in candidates:
            try:
                if mode == "http":
                    import clickhouse_connect
                    client = clickhouse_connect.get_client(
                        host=conn.host,
                        port=port,
                        username=conn.username or "default",
                        password=conn.password or "",
                        database=conn.database or "default",
                        connect_timeout=5,
                        send_receive_timeout=10,
                    )
                    client.query("SELECT 1")
                    pairs = []
                    try:
                        r1 = client.query("""
                            SELECT metric, value
                            FROM system.metrics
                            WHERE metric IN ('Query')
                        """)
                        r2 = client.query("""
                            SELECT metric, value
                            FROM system.asynchronous_metrics
                            WHERE metric IN ('MemoryTracking', 'OSMemoryTotal')
                        """)
                        r3 = client.query("""
                            SELECT 'MaxThreads' AS metric, toFloat64(value) AS value
                            FROM system.settings
                            WHERE name='max_threads'
                        """)
                        pairs = (r1.result_rows or []) + (r2.result_rows or []) + (r3.result_rows or [])
                    except Exception:
                        pairs = []
                    try:
                        client.close()
                    except Exception:
                        pass
                    db_cpu_pct, memory_pct = _derive_metrics_from_pairs(pairs)
                    return "Online", db_cpu_pct, memory_pct

                from clickhouse_driver import Client
                client = Client(
                    host=conn.host,
                    port=port,
                    user=conn.username or "default",
                    password=conn.password or "",
                    database=conn.database or "default",
                    connect_timeout=5,
                    send_receive_timeout=5,
                )
                client.execute("SELECT 1")
                pairs = []
                try:
                    q1 = client.execute("""
                        SELECT metric, value
                        FROM system.metrics
                        WHERE metric IN ('Query')
                    """)
                    q2 = client.execute("""
                        SELECT metric, value
                        FROM system.asynchronous_metrics
                        WHERE metric IN ('MemoryTracking', 'OSMemoryTotal')
                    """)
                    q3 = client.execute("""
                        SELECT 'MaxThreads' AS metric, toFloat64(value) AS value
                        FROM system.settings
                        WHERE name='max_threads'
                    """)
                    pairs = (q1 or []) + (q2 or []) + (q3 or [])
                except Exception:
                    pairs = []
                try:
                    client.disconnect()
                except Exception:
                    pass
                db_cpu_pct, memory_pct = _derive_metrics_from_pairs(pairs)
                return "Online", db_cpu_pct, memory_pct
            except Exception:
                continue
        return "Offline", 0.0, 0.0

    rows = []
    requested_status = str(request.GET.get("status", "") or "").strip().lower()
    if requested_status not in {"online", "offline"}:
        requested_status = ""
    requested_backup = str(request.GET.get("backup", "") or "").strip().lower()
    if requested_backup not in {"missing"}:
        requested_backup = ""
    registered = str(request.GET.get("registered", "") or "").strip() == "1"

    for conn in OracleConnection.objects.all().order_by("name"):
        target = str(conn.service_name or conn.sid or "").strip() or "-"
        rows.append({
            "db_type": "Oracle",
            "name": conn.name,
            "host": conn.host,
            "target": target,
            "source": "Connection",
            "status": _login_status_oracle(conn),
            "uptime": "-",
            "db_cpu": 0.0,
            "memory": 0.0,
            "open_url": f"/monitor/oracle/dashboard/{conn.id}/",
        })

    for conn in PostgresConnection.objects.all().order_by("name"):
        pg_status, pg_uptime, pg_cpu, pg_memory = _login_status_postgres(conn)
        rows.append({
            "db_type": "PostgreSQL",
            "name": conn.name,
            "host": conn.host,
            "target": conn.database or "postgres",
            "source": "Connection",
            "status": pg_status,
            "uptime": pg_uptime,
            "db_cpu": float(pg_cpu or 0.0),
            "memory": float(pg_memory or 0.0),
            "open_url": f"/monitor/postgres/dashboard/{conn.id}/",
        })

    for conn in MySQLConnection.objects.all().order_by("name"):
        rows.append({
            "db_type": "MySQL",
            "name": conn.name,
            "host": conn.host,
            "target": conn.database or "-",
            "source": "Connection",
            "status": _login_status_mysql(conn),
            "uptime": "-",
            "db_cpu": 0.0,
            "memory": 0.0,
            "open_url": f"/monitor/mysql/dashboard/{conn.id}/",
        })

    for conn in ClickhouseConnection.objects.all().order_by("name"):
        ch_status, ch_cpu, ch_memory = _login_status_clickhouse(conn)
        rows.append({
            "db_type": "ClickHouse",
            "name": conn.name,
            "host": conn.host,
            "target": conn.database or "default",
            "source": "Connection",
            "status": ch_status,
            "uptime": "-",
            "db_cpu": float(ch_cpu or 0.0),
            "memory": float(ch_memory or 0.0),
            "open_url": f"/monitor/clickhouse/dashboard/{conn.id}/",
        })

    for conn in MongoConnection.objects.all().order_by("name"):
        rows.append({
            "db_type": "MongoDB",
            "name": conn.name,
            "host": conn.host,
            "target": conn.database or "-",
            "source": "Connection",
            "status": _login_status_mongo(conn),
            "uptime": "-",
            "db_cpu": 0.0,
            "memory": 0.0,
            "open_url": f"/monitor/mongo/dashboard/{conn.id}/",
        })

    accessible_names = _accessible_agent_names_for_user(request.user)
    now = timezone.now()
    try:
        online_window_sec = int(
            getattr(settings, "DASHBOARD_ONLINE_WINDOW_SEC", 0)
            or os.getenv("DASHBOARD_ONLINE_WINDOW_SEC", "120")
        )
    except Exception:
        online_window_sec = 120
    latest_metric_by_agent = {}
    for metric in AgentMetric.objects.filter(agent_name__in=accessible_names).order_by("agent_name", "-timestamp"):
        if metric.agent_name not in latest_metric_by_agent:
            latest_metric_by_agent[metric.agent_name] = metric

    oracle_backup_by_agent = {}
    for snap in OracleDbSnapshot.objects.filter(agent_name__in=accessible_names).order_by("-timestamp"):
        if snap.agent_name not in oracle_backup_by_agent:
            oracle_backup_by_agent[snap.agent_name] = snap.backup_rman or {}

    sql_backup_by_agent = {}
    for snap in SqlServerDbSnapshot.objects.filter(agent_name__in=accessible_names).order_by("-timestamp"):
        if snap.agent_name not in sql_backup_by_agent:
            sql_backup_by_agent[snap.agent_name] = snap.backup_sqlserver or {}

    for agent in Agent.objects.filter(agent_name__in=accessible_names).exclude(db_type="Other").order_by("db_type", "agent_name"):
        hb = agent.last_heartbeat
        metric = latest_metric_by_agent.get(agent.agent_name)
        metric_ts = getattr(metric, "timestamp", None)
        freshness_ts = hb
        if metric_ts and (not freshness_ts or metric_ts > freshness_ts):
            freshness_ts = metric_ts
        is_online = bool(freshness_ts and (now - freshness_ts).total_seconds() <= max(online_window_sec, 60))
        status = "Online" if is_online else "Offline"
        db_cpu_val = float(getattr(metric, "db_cpu", 0) or 0)
        memory_val = float(getattr(metric, "host_memory", 0) or 0)

        backup_status = "Unknown"
        has_backup = None
        if str(agent.db_type or "") == "Oracle":
            bk = oracle_backup_by_agent.get(agent.agent_name) or {}
            bstatus = str(bk.get("last_backup_status") or "").strip().upper()
            has_backup = bool(bk.get("last_backup_end") or bstatus in {"COMPLETED", "SUCCESS", "DONE"})
            backup_status = "Available" if has_backup else "Missing"
        elif str(agent.db_type or "") == "SQLServer":
            bk = sql_backup_by_agent.get(agent.agent_name) or {}
            bstatus = str(bk.get("last_backup_status") or "").strip().upper()
            has_backup = bool(
                bk.get("last_backup_end")
                or bk.get("last_full_backup_time")
                or bstatus in {"COMPLETED", "SUCCESS", "DONE"}
            )
            backup_status = "Available" if has_backup else "Missing"

        rows.append({
            "db_type": "SQL Server" if str(agent.db_type or "") == "SQLServer" else str(agent.db_type or "Database"),
            "name": agent.agent_name,
            "host": agent.hostname or agent.ip_address or "-",
            "target": agent.environment or "-",
            "source": "Agent",
            "status": status,
            "uptime": _format_uptime_days(int(agent.last_seen_uptime or 0)),
            "db_cpu": db_cpu_val,
            "memory": memory_val,
            "has_backup": has_backup,
            "backup_status": backup_status,
            "open_url": f"/monitor/agent/{quote(str(agent.agent_name), safe='')}/",
        })

    rows.sort(key=lambda r: (r["db_type"], r["name"].lower()))

    all_type_counts = defaultdict(int)
    for row in rows:
        all_type_counts[row["db_type"]] += 1

    agent_rows = [r for r in rows if r.get("source") == "Agent"]
    online_count = sum(1 for r in agent_rows if r.get("status") == "Online")
    offline_count = sum(1 for r in agent_rows if r.get("status") == "Offline")
    without_backup_count = sum(1 for r in agent_rows if r.get("backup_status") == "Missing")

    filtered_rows = []
    for row in rows:
        if requested_status:
            if str(row.get("status") or "").lower() != requested_status:
                continue
        if requested_backup == "missing":
            if row.get("source") != "Agent" or row.get("backup_status") != "Missing":
                continue
        filtered_rows.append(row)

    filtered_metric_rows = [
        r for r in filtered_rows
        if str(r.get("status") or "").lower() == "online"
    ]
    top_cpu_rows = sorted(filtered_metric_rows, key=lambda r: float(r.get("db_cpu") or 0.0), reverse=True)[:5]
    top_memory_rows = sorted(filtered_metric_rows, key=lambda r: float(r.get("memory") or 0.0), reverse=True)[:5]

    db_charts = {
        "db_types": {
            "labels": [x["db_type"] for x in sorted([{"db_type": k, "count": v} for k, v in all_type_counts.items()], key=lambda x: x["db_type"])],
            "values": [x["count"] for x in sorted([{"db_type": k, "count": v} for k, v in all_type_counts.items()], key=lambda x: x["db_type"])],
        },
        "top_cpu": {
            "labels": [r["name"] for r in top_cpu_rows],
            "values": [float(r.get("db_cpu") or 0.0) for r in top_cpu_rows],
        },
        "top_memory": {
            "labels": [r["name"] for r in top_memory_rows],
            "values": [float(r.get("memory") or 0.0) for r in top_memory_rows],
        },
    }

    context = {
        "rows": filtered_rows,
        "counts": sorted([{"db_type": k, "count": v} for k, v in all_type_counts.items()], key=lambda x: x["db_type"]),
        "total_count": len(rows),
        "online_count": online_count,
        "offline_count": offline_count,
        "without_backup_count": without_backup_count,
        "selected_status": requested_status,
        "selected_backup": requested_backup,
        "top_cpu_rows": top_cpu_rows,
        "top_memory_rows": top_memory_rows,
        "db_charts": json.dumps(db_charts),
        "registered": registered,
    }
    return render(request, "databases_overview.html", context)


@login_required(login_url='login')
@role_required(["Admin", "Operator", "Viewer"])
def agent_monitoring(request):
    from urllib.parse import quote
    api_base_url = str(
        getattr(settings, "ACTINSIGHTS_API_BASE_URL", "")
        or os.getenv("ACTINSIGHTS_API_BASE_URL", "https://assetapi.actinsights.in:8443")
    ).rstrip("/")
    username = str(
        getattr(settings, "ACTINSIGHTS_API_USERNAME", "")
        or os.getenv("ACTINSIGHTS_API_USERNAME", "")
    ).strip()
    password = str(
        getattr(settings, "ACTINSIGHTS_API_PASSWORD", "")
        or os.getenv("ACTINSIGHTS_API_PASSWORD", "")
    ).strip()
    timeout_sec = max(
        int(
            getattr(settings, "ACTINSIGHTS_API_TIMEOUT_SEC", 0)
            or os.getenv("ACTINSIGHTS_API_TIMEOUT_SEC", "20")
        ),
        5,
    )
    verify_ssl_setting = (
        getattr(settings, "ACTINSIGHTS_API_VERIFY_SSL", None)
        if getattr(settings, "ACTINSIGHTS_API_VERIFY_SSL", None) is not None
        else os.getenv("ACTINSIGHTS_API_VERIFY_SSL", "1")
    )
    ca_bundle_path = str(
        getattr(settings, "ACTINSIGHTS_API_CA_BUNDLE", "")
        or os.getenv("ACTINSIGHTS_API_CA_BUNDLE", "")
    ).strip()

    if isinstance(verify_ssl_setting, bool):
        verify_ssl = verify_ssl_setting
    else:
        verify_ssl = str(verify_ssl_setting).strip().lower() in {"1", "true", "yes", "on"}
    verify_arg = ca_bundle_path if ca_bundle_path else verify_ssl

    context = {
        "agents": [],
        "online_count": 0,
        "offline_count": 0,
        "error": "",
        "api_base_url": api_base_url,
        "user_display_name": get_user_display_name(request.user),
        "can_manage_users": (get_user_role(request.user) == "Admin"),
        "agent_monitoring_critical_count": 0,
    }
    requested_status = str(request.GET.get("status", "") or "").strip().lower()
    if requested_status not in {"online", "offline"}:
        requested_status = ""

    if not username or not password:
        context["error"] = (
            "Missing external API credentials. Set ACTINSIGHTS_API_USERNAME and ACTINSIGHTS_API_PASSWORD."
        )
        return render(request, "agent_monitoring.html", context)

    try:
        import requests
    except Exception as ex:
        context["error"] = f"'requests' dependency is unavailable: {ex}"
        return render(request, "agent_monitoring.html", context)

    if verify_arg is False:
        try:
            import urllib3
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        except Exception:
            pass

    login_url = f"{api_base_url}/api/auth/login"
    metrics_url = f"{api_base_url}/api/metrics/agents/live"

    try:
        login_resp = requests.post(
            login_url,
            data={"username": username, "password": password},
            timeout=timeout_sec,
            verify=verify_arg,
        )
    except Exception as ex:
        msg = f"Failed to reach login API: {ex}"
        if "CERTIFICATE_VERIFY_FAILED" in str(ex) or "SSLCertVerificationError" in str(ex):
            msg += (
                " | Set ACTINSIGHTS_API_CA_BUNDLE to your CA bundle path, "
                "or set ACTINSIGHTS_API_VERIFY_SSL=False for non-production/internal testing."
            )
        context["error"] = msg
        return render(request, "agent_monitoring.html", context)

    if login_resp.status_code >= 400:
        body = (login_resp.text or "").strip()
        if len(body) > 300:
            body = body[:300] + "..."
        context["error"] = f"Login failed ({login_resp.status_code}): {body}"
        return render(request, "agent_monitoring.html", context)

    token = ""
    try:
        login_json = login_resp.json()
        if isinstance(login_json, dict):
            token = str(login_json.get("access_token") or "").strip()
    except Exception:
        token = ""

    if not token:
        context["error"] = "Login succeeded but no access token was returned."
        return render(request, "agent_monitoring.html", context)

    try:
        agents_resp = requests.get(
            metrics_url,
            headers={"Authorization": f"Bearer {token}"},
            timeout=timeout_sec,
            verify=verify_arg,
        )
    except Exception as ex:
        context["error"] = f"Failed to fetch live agents: {ex}"
        return render(request, "agent_monitoring.html", context)

    if agents_resp.status_code >= 400:
        body = (agents_resp.text or "").strip()
        if len(body) > 300:
            body = body[:300] + "..."
        context["error"] = f"Live agents API failed ({agents_resp.status_code}): {body}"
        return render(request, "agent_monitoring.html", context)

    try:
        payload = agents_resp.json()
    except Exception as ex:
        context["error"] = f"Live agents API returned invalid JSON: {ex}"
        return render(request, "agent_monitoring.html", context)

    if not isinstance(payload, list):
        context["error"] = "Live agents API returned unexpected response format."
        return render(request, "agent_monitoring.html", context)

    rows = []
    os_counts = {}
    online_count = 0
    offline_count = 0
    critical_count = 0
    warning_count = 0
    healthy_count = 0
    total_cpu = 0.0
    total_memory = 0.0
    total_disk = 0.0
    metric_rows = 0

    def _to_float(value, default=0.0):
        try:
            return float(value)
        except Exception:
            return float(default)

    def _max_disk_percent(value):
        if isinstance(value, dict):
            vals = [_to_float(v, 0.0) for v in value.values()]
            return max(vals) if vals else 0.0
        return _to_float(value, 0.0)

    def _normalize_os_label(raw_value):
        raw = str(raw_value or "").strip()
        if not raw:
            return "Unknown"
        low = raw.lower()
        if "windows server" in low:
            return "Windows Server"
        if "windows" in low:
            return "Windows"
        if "ubuntu" in low:
            return "Ubuntu Linux"
        if "red hat" in low or "rhel" in low:
            return "RHEL"
        if "centos" in low:
            return "CentOS"
        if "debian" in low:
            return "Debian Linux"
        if "linux" in low:
            return "Linux"
        if "mac os" in low or "macos" in low or "darwin" in low:
            return "macOS"
        return raw

    def _compute_severity(status, cpu_value, memory_value, disk_value, open_ports_count):
        reasons = []
        severity_rank = 0
        if status != "online":
            severity_rank = max(severity_rank, 2)
            reasons.append("Agent offline")
        if cpu_value >= 90:
            severity_rank = max(severity_rank, 2)
            reasons.append(f"CPU high ({cpu_value:.1f}%)")
        elif cpu_value >= 75:
            severity_rank = max(severity_rank, 1)
            reasons.append(f"CPU elevated ({cpu_value:.1f}%)")
        if memory_value >= 92:
            severity_rank = max(severity_rank, 2)
            reasons.append(f"Memory high ({memory_value:.1f}%)")
        elif memory_value >= 82:
            severity_rank = max(severity_rank, 1)
            reasons.append(f"Memory elevated ({memory_value:.1f}%)")
        if disk_value >= 95:
            severity_rank = max(severity_rank, 2)
            reasons.append(f"Disk near full ({disk_value:.1f}%)")
        elif disk_value >= 85:
            severity_rank = max(severity_rank, 1)
            reasons.append(f"Disk usage high ({disk_value:.1f}%)")
        if open_ports_count >= 55:
            severity_rank = max(severity_rank, 2)
            reasons.append(f"Open ports unusually high ({open_ports_count})")
        elif open_ports_count >= 35:
            severity_rank = max(severity_rank, 1)
            reasons.append(f"Open ports elevated ({open_ports_count})")

        if severity_rank >= 2:
            return "critical", reasons
        if severity_rank == 1:
            return "warning", reasons
        return "healthy", ["Normal telemetry profile"]

    for item in payload:
        if not isinstance(item, dict):
            continue

        status = str(item.get("status", "") or "").strip().lower()
        if requested_status and status != requested_status:
            continue
        if status == "online":
            online_count += 1
        elif status == "offline":
            offline_count += 1

        cpu_value = _to_float(item.get("cpu_usage"), 0.0)
        memory_value = _to_float(item.get("memory_percent"), 0.0)
        disk_value = _max_disk_percent(item.get("disk_percent"))
        open_ports_count = int(_to_float(item.get("open_ports_count"), 0))
        severity, reasons = _compute_severity(status, cpu_value, memory_value, disk_value, open_ports_count)
        if severity == "critical":
            critical_count += 1
        elif severity == "warning":
            warning_count += 1
        else:
            healthy_count += 1

        total_cpu += cpu_value
        total_memory += memory_value
        total_disk += disk_value
        metric_rows += 1

        action_url = f"/monitor/agent-monitoring/{quote(str(item.get('hostname', '') or '-'), safe='')}/"
        rows.append({
            "hostname": str(item.get("hostname", "") or "-"),
            "ip": str(item.get("ip", "") or "-"),
            "os": str(item.get("os", "") or "-"),
            "status": status or "unknown",
            "cpu_usage": cpu_value,
            "memory_percent": memory_value,
            "disk_percent": disk_value,
            "open_ports_count": open_ports_count,
            "severity": severity,
            "severity_reason": "; ".join(reasons[:3]),
            "action_url": action_url,
        })
        os_key = _normalize_os_label(item.get("os", ""))
        os_counts[os_key] = int(os_counts.get(os_key, 0)) + 1

    rows.sort(
        key=lambda r: (
            0 if r["severity"] == "critical" else 1 if r["severity"] == "warning" else 2,
            0 if r["status"] != "online" else 1,
            -float(r.get("cpu_usage", 0.0)),
            -float(r.get("memory_percent", 0.0)),
        )
    )

    alerts = []
    for row in rows:
        if row["severity"] == "healthy":
            continue
        alerts.append(
            {
                "severity": row["severity"],
                "hostname": row["hostname"],
                "status": row["status"],
                "message": row["severity_reason"],
                "action_url": row["action_url"],
            }
        )
    alerts_all = alerts
    alerts = alerts[:12]
    critical_alerts = [a for a in alerts_all if a.get("severity") == "critical"]
    warning_alerts = [a for a in alerts_all if a.get("severity") == "warning"]

    patch_alerts = []
    critical_candidates = [r for r in rows if r.get("severity") == "critical"][:8]
    headers = {"Authorization": f"Bearer {token}"}
    for row in critical_candidates:
        host = str(row.get("hostname") or "").strip()
        if not host or host == "-":
            continue
        detail_url = f"{api_base_url}/api/agents/{quote(host, safe='')}"
        try:
            detail_resp = requests.get(detail_url, headers=headers, timeout=min(timeout_sec, 12), verify=verify_arg)
            if detail_resp.status_code >= 400:
                continue
            detail_payload = detail_resp.json()
        except Exception:
            continue
        if not isinstance(detail_payload, dict):
            continue
        hardening_checks = detail_payload.get("hardening_checks")
        if not isinstance(hardening_checks, dict):
            continue

        failed_checks = []
        for key, value in hardening_checks.items():
            if isinstance(value, dict):
                status_value = str(value.get("status", "")).strip().upper()
                if status_value == "FAIL":
                    failed_checks.append(key)
                continue
            if str(value).strip().upper() == "FAIL":
                failed_checks.append(key)

        if not failed_checks:
            continue

        patch_alerts.append(
            {
                "hostname": host,
                "status": row.get("status", "unknown"),
                "failed_checks": ", ".join(failed_checks[:6]),
                "failed_count": len(failed_checks),
                "action_url": row.get("action_url"),
            }
        )

    avg_cpu = (total_cpu / metric_rows) if metric_rows else 0.0
    avg_memory = (total_memory / metric_rows) if metric_rows else 0.0
    avg_disk = (total_disk / metric_rows) if metric_rows else 0.0
    status_chart = {
        "online": online_count,
        "offline": offline_count,
        "unknown": max(len(rows) - online_count - offline_count, 0),
    }
    severity_chart = {
        "critical": critical_count,
        "warning": warning_count,
        "healthy": healthy_count,
    }
    os_distribution = sorted(
        [{"name": k, "count": int(v)} for k, v in os_counts.items()],
        key=lambda x: (-x["count"], x["name"].lower()),
    )

    context.update(
        {
            "agents": rows,
            "online_count": online_count,
            "offline_count": offline_count,
            "total_count": len(rows),
            "critical_count": critical_count,
            "warning_count": warning_count,
            "healthy_count": healthy_count,
            "avg_cpu": avg_cpu,
            "avg_memory": avg_memory,
            "avg_disk": avg_disk,
            "alerts": alerts,
            "alerts_all": alerts_all,
            "critical_alerts": critical_alerts,
            "warning_alerts": warning_alerts,
            "patch_alerts": patch_alerts,
            "top_risk_agents": rows[:5],
            "status_chart": status_chart,
            "severity_chart": severity_chart,
            "os_distribution": os_distribution,
            "last_refresh": timezone.now(),
            "agent_monitoring_critical_count": critical_count,
        }
    )
    return render(request, "agent_monitoring.html", context)


@login_required(login_url='login')
@role_required(["Admin", "Operator", "Viewer"])
def agent_monitoring_detail(request, hostname):
    from urllib.parse import quote

    api_base_url = str(
        getattr(settings, "ACTINSIGHTS_API_BASE_URL", "")
        or os.getenv("ACTINSIGHTS_API_BASE_URL", "https://assetapi.actinsights.in:8443")
    ).rstrip("/")
    username = str(
        getattr(settings, "ACTINSIGHTS_API_USERNAME", "")
        or os.getenv("ACTINSIGHTS_API_USERNAME", "")
    ).strip()
    password = str(
        getattr(settings, "ACTINSIGHTS_API_PASSWORD", "")
        or os.getenv("ACTINSIGHTS_API_PASSWORD", "")
    ).strip()
    timeout_sec = max(
        int(
            getattr(settings, "ACTINSIGHTS_API_TIMEOUT_SEC", 0)
            or os.getenv("ACTINSIGHTS_API_TIMEOUT_SEC", "20")
        ),
        5,
    )
    verify_ssl_setting = (
        getattr(settings, "ACTINSIGHTS_API_VERIFY_SSL", None)
        if getattr(settings, "ACTINSIGHTS_API_VERIFY_SSL", None) is not None
        else os.getenv("ACTINSIGHTS_API_VERIFY_SSL", "1")
    )
    ca_bundle_path = str(
        getattr(settings, "ACTINSIGHTS_API_CA_BUNDLE", "")
        or os.getenv("ACTINSIGHTS_API_CA_BUNDLE", "")
    ).strip()
    if isinstance(verify_ssl_setting, bool):
        verify_ssl = verify_ssl_setting
    else:
        verify_ssl = str(verify_ssl_setting).strip().lower() in {"1", "true", "yes", "on"}
    verify_arg = ca_bundle_path if ca_bundle_path else verify_ssl

    context = {
        "error": "",
        "api_base_url": api_base_url,
        "hostname": hostname,
        "agent": {},
        "history_rows": [],
        "history_hours": 1,
        "inventory": {},
        "inventory_error": "",
    }

    if not username or not password:
        context["error"] = (
            "Missing external API credentials. Set ACTINSIGHTS_API_USERNAME and ACTINSIGHTS_API_PASSWORD."
        )
        return render(request, "agent_monitoring_detail.html", context)

    try:
        import requests
    except Exception as ex:
        context["error"] = f"'requests' dependency is unavailable: {ex}"
        return render(request, "agent_monitoring_detail.html", context)

    if verify_arg is False:
        try:
            import urllib3
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        except Exception:
            pass

    login_url = f"{api_base_url}/api/auth/login"
    encoded_host = quote(str(hostname), safe="")
    detail_url = f"{api_base_url}/api/agents/{encoded_host}"
    live_url = f"{api_base_url}/api/metrics/agents/live"
    history_url = f"{api_base_url}/api/metrics/agents/{encoded_host}/history?hours=1"
    inventory_url = f"{api_base_url}/device-inventory/{encoded_host}"

    try:
        login_resp = requests.post(
            login_url,
            data={"username": username, "password": password},
            timeout=timeout_sec,
            verify=verify_arg,
        )
    except Exception as ex:
        context["error"] = f"Failed to reach login API: {ex}"
        return render(request, "agent_monitoring_detail.html", context)

    if login_resp.status_code >= 400:
        body = (login_resp.text or "").strip()
        if len(body) > 300:
            body = body[:300] + "..."
        context["error"] = f"Login failed ({login_resp.status_code}): {body}"
        return render(request, "agent_monitoring_detail.html", context)

    token = ""
    try:
        login_json = login_resp.json()
        if isinstance(login_json, dict):
            token = str(login_json.get("access_token") or "").strip()
    except Exception:
        token = ""
    if not token:
        context["error"] = "Login succeeded but no access token was returned."
        return render(request, "agent_monitoring_detail.html", context)

    headers = {"Authorization": f"Bearer {token}"}
    live_status = ""
    try:
        live_resp = requests.get(live_url, headers=headers, timeout=timeout_sec, verify=verify_arg)
        if live_resp.status_code < 400:
            live_payload = live_resp.json()
            if isinstance(live_payload, list):
                wanted = str(hostname or "").strip().lower()
                for item in live_payload:
                    if not isinstance(item, dict):
                        continue
                    candidates = [
                        str(item.get("hostname") or "").strip().lower(),
                        str(item.get("agent_name") or "").strip().lower(),
                    ]
                    if wanted and wanted in candidates:
                        live_status = str(item.get("status") or "").strip().lower()
                        break
    except Exception:
        live_status = ""
    try:
        detail_resp = requests.get(detail_url, headers=headers, timeout=timeout_sec, verify=verify_arg)
    except Exception as ex:
        context["error"] = f"Failed to fetch hostname details: {ex}"
        return render(request, "agent_monitoring_detail.html", context)
    if detail_resp.status_code >= 400:
        body = (detail_resp.text or "").strip()
        if len(body) > 300:
            body = body[:300] + "..."
        context["error"] = f"Hostname details API failed ({detail_resp.status_code}): {body}"
        return render(request, "agent_monitoring_detail.html", context)

    try:
        detail_payload = detail_resp.json()
    except Exception as ex:
        context["error"] = f"Hostname details API returned invalid JSON: {ex}"
        return render(request, "agent_monitoring_detail.html", context)

    try:
        history_resp = requests.get(history_url, headers=headers, timeout=timeout_sec, verify=verify_arg)
    except Exception as ex:
        context["error"] = f"Failed to fetch hostname history: {ex}"
        return render(request, "agent_monitoring_detail.html", context)
    if history_resp.status_code >= 400:
        body = (history_resp.text or "").strip()
        if len(body) > 300:
            body = body[:300] + "..."
        context["error"] = f"Hostname history API failed ({history_resp.status_code}): {body}"
        return render(request, "agent_monitoring_detail.html", context)

    try:
        history_payload = history_resp.json()
    except Exception as ex:
        context["error"] = f"Hostname history API returned invalid JSON: {ex}"
        return render(request, "agent_monitoring_detail.html", context)

    inventory_payload = {}
    try:
        inventory_resp = requests.get(
            inventory_url,
            headers={"accept": "application/json"},
            timeout=timeout_sec,
            verify=verify_arg,
        )
        if inventory_resp.status_code < 400:
            try:
                parsed_inventory = inventory_resp.json()
                if isinstance(parsed_inventory, dict):
                    inventory_payload = parsed_inventory
            except Exception:
                context["inventory_error"] = "Device inventory returned non-JSON response."
        else:
            body = (inventory_resp.text or "").strip()
            if len(body) > 220:
                body = body[:220] + "..."
            context["inventory_error"] = (
                f"Device inventory API failed ({inventory_resp.status_code})"
                + (f": {body}" if body else "")
            )
    except Exception as ex:
        context["inventory_error"] = f"Failed to fetch device inventory: {ex}"

    if not isinstance(detail_payload, dict):
        detail_payload = {}
    if not isinstance(history_payload, list):
        history_payload = []

    hardening_checks = detail_payload.get("hardening_checks")
    if not isinstance(hardening_checks, dict):
        hardening_checks = {}

    def _disk_to_text(value):
        if isinstance(value, dict):
            parts = []
            for k, v in value.items():
                try:
                    parts.append(f"{k}: {float(v):.2f}%")
                except Exception:
                    parts.append(f"{k}: {v}")
            return ", ".join(parts)
        return value

    merged_hostname = inventory_payload.get("hostname") or detail_payload.get("hostname", hostname)
    merged_ip = inventory_payload.get("ip") or detail_payload.get("ip", "-")
    merged_os = inventory_payload.get("os") or detail_payload.get("os", "-")
    merged_status = str(
        live_status
        or detail_payload.get("status")
        or inventory_payload.get("status")
        or "unknown"
    ).lower()
    merged_cpu = inventory_payload.get("cpu", detail_payload.get("cpu", "-"))
    merged_memory = inventory_payload.get("memory", detail_payload.get("memory", "-"))
    merged_disk = inventory_payload.get("disk", detail_payload.get("disk", "-"))
    merged_open_ports = inventory_payload.get("open_ports")
    if not isinstance(merged_open_ports, list):
        merged_open_ports = detail_payload.get("open_ports")
    if not isinstance(merged_open_ports, list):
        merged_open_ports = []

    hardening_checks = inventory_payload.get("hardening_checks") or hardening_checks
    if not isinstance(hardening_checks, dict):
        hardening_checks = {}

    context["agent"] = {
        "hostname": merged_hostname,
        "ip": merged_ip,
        "timestamp": inventory_payload.get("timestamp", detail_payload.get("timestamp", "-")),
        "cpu": merged_cpu,
        "memory": merged_memory,
        "disk": _disk_to_text(merged_disk),
        "os": merged_os,
        "status": merged_status,
        "agent_version": inventory_payload.get("agent_version", detail_payload.get("agent_version", "-")),
        "last_seen": inventory_payload.get("last_seen", detail_payload.get("last_seen", "-")),
        "open_ports": merged_open_ports,
        "hardening_checks": hardening_checks,
    }

    mac_addresses = inventory_payload.get("mac_addresses")
    if not isinstance(mac_addresses, list):
        mac_addresses = inventory_payload.get("MAC Addresses")
    if not isinstance(mac_addresses, list):
        mac_addresses = []

    installed_software = inventory_payload.get("Installed Software")
    if not isinstance(installed_software, list):
        installed_software = []

    context["inventory"] = {
        "manufacturer": inventory_payload.get("Manufacturer", "-"),
        "model": inventory_payload.get("Model", "-"),
        "serial_number": inventory_payload.get("Serial Number", "-"),
        "processor": inventory_payload.get("Processor", "-"),
        "device_type": inventory_payload.get("Device Type", "-"),
        "total_ram_gb": inventory_payload.get("total_ram_gb", "-"),
        "free_ram_mb": inventory_payload.get("free_ram_mb", "-"),
        "ram_modules_count": inventory_payload.get("ram_modules_count", "-"),
        "current_user": inventory_payload.get("current_user", "-"),
        "logged_user": inventory_payload.get("logged_user", "-"),
        "primary_mac": inventory_payload.get("primary_mac", "-"),
        "mac_addresses": mac_addresses,
        "latest_patch_installed": inventory_payload.get("Latest Patch Installed", "-"),
        "patch_installed_on": (
            inventory_payload.get("Patch Installed On", {}).get("DateTime", "-")
            if isinstance(inventory_payload.get("Patch Installed On"), dict)
            else inventory_payload.get("Patch Installed On", "-")
        ),
        "installed_software_count": inventory_payload.get("Installed Software Count", len(installed_software)),
        "installed_software": installed_software,
    }

    def _as_float(value):
        try:
            return float(value)
        except Exception:
            return 0.0

    cpu_num = _as_float(merged_cpu)
    memory_num = _as_float(merged_memory)
    if isinstance(merged_disk, dict):
        disk_num = max([_as_float(v) for v in merged_disk.values()] or [0.0])
    else:
        disk_num = _as_float(merged_disk)
    open_ports_count = len(merged_open_ports)

    failed_checks = []
    for key, value in hardening_checks.items():
        if isinstance(value, dict):
            if str(value.get("status", "")).strip().upper() == "FAIL":
                failed_checks.append(key)
            continue
        if str(value).strip().upper() == "FAIL":
            failed_checks.append(key)

    risk_points = 0
    if merged_status != "online":
        risk_points += 2
    if cpu_num >= 90:
        risk_points += 2
    elif cpu_num >= 75:
        risk_points += 1
    if memory_num >= 90:
        risk_points += 2
    elif memory_num >= 80:
        risk_points += 1
    if disk_num >= 95:
        risk_points += 2
    elif disk_num >= 85:
        risk_points += 1
    if open_ports_count >= 55:
        risk_points += 2
    elif open_ports_count >= 35:
        risk_points += 1
    if len(failed_checks) >= 3:
        risk_points += 2
    elif len(failed_checks) > 0:
        risk_points += 1

    if risk_points >= 6:
        risk_level = "critical"
    elif risk_points >= 3:
        risk_level = "warning"
    else:
        risk_level = "healthy"

    context["risk"] = {
        "level": risk_level,
        "score": risk_points,
        "failed_hardening_checks": len(failed_checks),
        "failed_hardening_list": failed_checks,
        "open_ports_count": open_ports_count,
    }
    hardening_rows = []
    for key, value in hardening_checks.items():
        if isinstance(value, dict):
            status_value = str(value.get("status", "")).strip().upper()
            result = ", ".join([f"{k}: {v}" for k, v in value.items()])
            severity = "critical" if status_value == "FAIL" else "healthy"
        else:
            raw = str(value)
            status_value = raw.strip().upper()
            result = raw
            severity = "critical" if status_value == "FAIL" else "healthy" if status_value == "PASS" else "warning"
        hardening_rows.append(
            {"name": key, "result": result, "severity": severity}
        )
    context["hardening_rows"] = hardening_rows

    rows = []
    for row in history_payload:
        if not isinstance(row, dict):
            continue
        rows.append(
            {
                "timestamp": row.get("timestamp", "-"),
                "cpu": row.get("cpu", "-"),
                "memory": row.get("memory", "-"),
                "disk": row.get("disk", "-"),
                "open_ports_count": row.get("open_ports_count", "-"),
                "status": str(row.get("status", "unknown") or "unknown").lower(),
            }
        )
    context["history_rows"] = rows

    return render(request, "agent_monitoring_detail.html", context)


@login_required(login_url='login')
@role_required(["Admin"])
@require_http_methods(["GET", "POST"])
def user_management(request):
    message = ""
    error = ""

    def _parse_ints(values):
        out = []
        for v in values:
            try:
                out.append(int(v))
            except Exception:
                continue
        return out

    if request.method == "POST":
        action = (request.POST.get("action") or "").strip()
        try:
            if action == "create_user":
                username = (request.POST.get("username") or "").strip()
                app_username = (request.POST.get("app_username") or "").strip() or username
                password = (request.POST.get("password") or "").strip()
                role = (request.POST.get("role") or "Viewer").strip()
                is_active = (request.POST.get("is_active") or "1") == "1"
                cloud_ids = _parse_ints(request.POST.getlist("cloud_account_ids"))
                agent_ids = _parse_ints(request.POST.getlist("agent_ids"))
                if not username or not password:
                    raise ValueError("Username and password are required.")
                if User.objects.filter(username=username).exists():
                    raise ValueError("Username already exists.")
                if AppUserProfile.objects.filter(app_username=app_username).exists():
                    raise ValueError("App username already exists.")
                if role not in {"Admin", "Operator", "Viewer"}:
                    role = "Viewer"
                user = User.objects.create_user(username=username, password=password)
                user.is_active = is_active
                user.is_staff = True
                user.save()
                grp = Group.objects.get(name=role)
                user.groups.set([grp])
                AppUserProfile.objects.update_or_create(
                    user=user,
                    defaults={"app_username": app_username, "is_active": is_active},
                )
                UserCloudAccess.objects.filter(user=user).delete()
                UserCloudAccess.objects.bulk_create(
                    [UserCloudAccess(user=user, cloud_account_id=cid, can_view=True) for cid in cloud_ids]
                )
                UserInstanceAccess.objects.filter(user=user).delete()
                UserInstanceAccess.objects.bulk_create(
                    [UserInstanceAccess(user=user, agent_id=aid, can_view=True) for aid in agent_ids]
                )
                message = f"User '{username}' created."

            elif action == "update_user":
                user_id = int(request.POST.get("user_id") or 0)
                if not user_id:
                    raise ValueError("Select user to update.")
                user = User.objects.get(id=user_id)
                app_username = (request.POST.get("app_username") or "").strip() or user.username
                role = (request.POST.get("role") or "Viewer").strip()
                is_active = (request.POST.get("is_active") or "1") == "1"
                reset_password = (request.POST.get("reset_password") or "").strip()
                cloud_ids = _parse_ints(request.POST.getlist("cloud_account_ids"))
                agent_ids = _parse_ints(request.POST.getlist("agent_ids"))
                if role not in {"Admin", "Operator", "Viewer"}:
                    role = "Viewer"
                existing = AppUserProfile.objects.filter(app_username=app_username).exclude(user=user)
                if existing.exists():
                    raise ValueError("App username already exists.")

                user.is_active = is_active
                user.is_staff = True
                if reset_password:
                    user.set_password(reset_password)
                user.save()
                grp = Group.objects.get(name=role)
                user.groups.set([grp])
                AppUserProfile.objects.update_or_create(
                    user=user,
                    defaults={"app_username": app_username, "is_active": is_active},
                )
                UserCloudAccess.objects.filter(user=user).delete()
                UserCloudAccess.objects.bulk_create(
                    [UserCloudAccess(user=user, cloud_account_id=cid, can_view=True) for cid in cloud_ids]
                )
                UserInstanceAccess.objects.filter(user=user).delete()
                UserInstanceAccess.objects.bulk_create(
                    [UserInstanceAccess(user=user, agent_id=aid, can_view=True) for aid in agent_ids]
                )
                message = f"User '{user.username}' updated."

            elif action == "delete_user":
                user_id = int(request.POST.get("user_id") or 0)
                if not user_id:
                    raise ValueError("Select user to delete.")
                user = User.objects.get(id=user_id)
                if user == request.user:
                    raise ValueError("You cannot delete your own logged-in user.")
                uname = user.username
                user.delete()
                message = f"User '{uname}' deleted."
        except Exception as ex:
            error = str(ex)

    users = User.objects.all().order_by("username")
    selected_user_id = int(request.GET.get("user_id") or request.POST.get("user_id") or 0)
    selected_user = users.filter(id=selected_user_id).first() if selected_user_id else users.first()
    selected_user_role = "Viewer"
    selected_app_username = ""
    selected_cloud_ids = set()
    selected_agent_ids = set()
    if selected_user:
        if selected_user.is_superuser or selected_user.groups.filter(name="Admin").exists():
            selected_user_role = "Admin"
        elif selected_user.groups.filter(name="Operator").exists():
            selected_user_role = "Operator"
        else:
            selected_user_role = "Viewer"
        selected_app_username = (getattr(selected_user, "app_profile", None).app_username if getattr(selected_user, "app_profile", None) else selected_user.username)
        selected_cloud_ids = set(UserCloudAccess.objects.filter(user=selected_user, can_view=True).values_list("cloud_account_id", flat=True))
        selected_agent_ids = set(UserInstanceAccess.objects.filter(user=selected_user, can_view=True).values_list("agent_id", flat=True))

    cloud_accounts = CloudAccount.objects.filter(is_active=True).order_by("provider", "account_name")
    agents = Agent.objects.order_by("agent_name")
    user_rows = []
    for u in users:
        role = "Viewer"
        if u.is_superuser or u.groups.filter(name="Admin").exists():
            role = "Admin"
        elif u.groups.filter(name="Operator").exists():
            role = "Operator"
        app_profile = getattr(u, "app_profile", None)
        user_rows.append(
            {
                "id": u.id,
                "username": u.username,
                "app_username": (app_profile.app_username if app_profile else u.username),
                "role": role,
                "is_active": u.is_active,
                "cloud_count": UserCloudAccess.objects.filter(user=u, can_view=True).count(),
                "agent_count": UserInstanceAccess.objects.filter(user=u, can_view=True).count(),
            }
        )

    context = {
        "message": message,
        "error": error,
        "users": users,
        "user_rows": user_rows,
        "selected_user": selected_user,
        "selected_user_role": selected_user_role,
        "selected_app_username": selected_app_username,
        "selected_cloud_ids": selected_cloud_ids,
        "selected_agent_ids": selected_agent_ids,
        "cloud_accounts": cloud_accounts,
        "agents": agents,
    }
    return render(request, "user_management.html", context)


@login_required(login_url='login')
@role_required(["Admin", "Operator", "Viewer"])
@require_http_methods(["GET", "POST"])
def infra_target_register(request):
    message = ""
    error = ""
    accessible_names = _accessible_agent_names_for_user(request.user)
    prefill = {
        "agent_name": (request.GET.get("agent") or "").strip(),
        "target_type": (request.GET.get("target_type") or "").strip().lower(),
        "target_name": (request.GET.get("target_name") or "").strip(),
        "target_subtype": (request.GET.get("target_subtype") or "").strip(),
    }
    if prefill["target_type"] not in {"database", "application", "service"}:
        prefill["target_type"] = "database"

    if request.method == "POST":
        deny = _deny_if_missing_permission(request, PERM_INFRA_MANAGE)
        if deny is not None:
            return deny
        try:
            agent_name = (request.POST.get("agent_name") or "").strip()
            target_type = (request.POST.get("target_type") or "").strip().lower()
            target_name = (request.POST.get("target_name") or "").strip()
            target_subtype = (request.POST.get("target_subtype") or "").strip()
            status = (request.POST.get("status") or "Monitoring").strip()
            source = (request.POST.get("source") or "manual_register").strip()
            notes = (request.POST.get("notes") or "").strip()
            if target_type not in {"database", "application", "service"}:
                raise ValueError("Invalid target type.")
            if not agent_name or not target_name:
                raise ValueError("Agent and target name are required.")
            if agent_name not in accessible_names:
                raise ValueError("Selected agent is outside your scope.")
            agent = Agent.objects.get(agent_name=agent_name)
            obj, created = RegisteredInfraTarget.objects.update_or_create(
                agent=agent,
                target_type=target_type,
                target_name=target_name,
                target_subtype=target_subtype,
                defaults={
                    "status": status if status in {"Pending", "Monitoring", "Disabled"} else "Monitoring",
                    "source": source or "manual_register",
                    "details": {"notes": notes},
                    "is_active": True,
                },
            )
            # If Oracle DB is registered from infra, bind it to an Oracle monitor agent target.
            if target_type == "database" and target_subtype.strip().lower() == "oracle":
                linked_oracle = (
                    Agent.objects.filter(
                        db_type="Oracle",
                        hostname=agent.hostname,
                        infra_monitoring_enabled=True,
                    )
                    .exclude(agent_name=agent.agent_name)
                    .order_by("-last_heartbeat", "agent_name")
                    .first()
                )

                monitor_meta = {"provider": "Oracle", "target_name": target_name}
                if linked_oracle:
                    monitor_meta["mode"] = "linked_existing_agent"
                    monitor_meta["linked_agent_name"] = linked_oracle.agent_name
                    obj.status = "Monitoring"
                    obj.details = {"notes": notes, "monitoring": monitor_meta}
                    obj.save(update_fields=["status", "details", "updated_at"])
                    message = (
                        f"{'Registered' if created else 'Updated'} Oracle DB target '{obj.target_name}' and linked "
                        f"to Oracle monitor agent '{linked_oracle.agent_name}'."
                    )
                else:
                    base_name = f"{agent.agent_name}_{re.sub(r'[^A-Za-z0-9_]+', '_', target_name).strip('_')}_oracle"
                    base_name = base_name[:90] if base_name else f"{agent.agent_name}_oracle"
                    candidate = base_name
                    suffix = 1
                    while Agent.objects.filter(agent_name=candidate).exists():
                        suffix += 1
                        candidate = f"{base_name[:80]}_{suffix}"
                    monitor_agent, was_created = Agent.objects.get_or_create(
                        agent_name=candidate,
                        defaults={
                            "hostname": agent.hostname,
                            "ip_address": agent.ip_address,
                            "os_type": agent.os_type,
                            "agent_version": "pending-oracle-agent",
                            "db_type": "Oracle",
                            "environment": agent.environment,
                            "infra_monitoring_enabled": True,
                        },
                    )
                    monitor_meta["mode"] = "placeholder_agent"
                    monitor_meta["linked_agent_name"] = monitor_agent.agent_name
                    monitor_meta["placeholder_created"] = bool(was_created)
                    obj.status = "Pending"
                    obj.details = {"notes": notes, "monitoring": monitor_meta}
                    obj.save(update_fields=["status", "details", "updated_at"])
                    message = (
                        f"{'Registered' if created else 'Updated'} Oracle DB target '{obj.target_name}'. "
                        f"Provisioned monitor agent '{monitor_agent.agent_name}'. "
                        f"Run oracle agent with ACTMON_AGENT_NAME={monitor_agent.agent_name} to start metrics."
                    )
            else:
                message = f"{'Registered' if created else 'Updated'} target '{obj.target_name}' for agent '{agent.agent_name}'."
            prefill = {
                "agent_name": agent.agent_name,
                "target_type": obj.target_type,
                "target_name": obj.target_name,
                "target_subtype": obj.target_subtype,
            }
        except Exception as ex:
            error = str(ex)

    registered_targets = RegisteredInfraTarget.objects.select_related("agent").order_by("-updated_at")[:200]
    context = {
        "message": message,
        "error": error,
        "prefill": prefill,
        "agents": Agent.objects.filter(agent_name__in=accessible_names).order_by("agent_name"),
        "registered_targets": registered_targets.filter(agent__agent_name__in=accessible_names),
    }
    return render(request, "infra_target_register.html", context)


@login_required(login_url='login')
@role_required(["Admin", "Operator", "Viewer"])
def infra_instances_overview(request):
    accessible_names = _accessible_agent_names_for_user(request.user)
    infra_action = (request.GET.get("infra_action") or "").strip().lower()
    infra_agent_name = (request.GET.get("infra_agent") or "").strip()
    if infra_action in {"remove", "restore"} and infra_agent_name:
        deny = _deny_if_missing_permission(request, PERM_INFRA_MANAGE)
        if deny is not None:
            return deny
        if infra_agent_name not in accessible_names:
            return HttpResponseForbidden("Insufficient permissions")
        agent_obj = Agent.objects.filter(agent_name=infra_agent_name).first()
        if agent_obj:
            agent_obj.infra_monitoring_enabled = infra_action == "restore"
            agent_obj.save(update_fields=["infra_monitoring_enabled", "updated_at"])
        next_qs = []
        keep_status = (request.GET.get("status") or "").strip().lower()
        keep_removed = (request.GET.get("show_removed") or "").strip()
        if keep_status:
            next_qs.append(f"status={keep_status}")
        if keep_removed:
            next_qs.append(f"show_removed={keep_removed}")
        next_url = "/monitor/infra/instances/"
        if next_qs:
            next_url = f"{next_url}?{'&'.join(next_qs)}"
        return redirect(next_url)

    status_filter = (request.GET.get("status") or "").strip().lower()
    show_removed = (request.GET.get("show_removed") or "").strip() == "1"
    now = timezone.now()
    rows = []
    agents_qs = Agent.objects.filter(agent_name__in=accessible_names).order_by("agent_name")
    if not show_removed:
        agents_qs = agents_qs.filter(infra_monitoring_enabled=True)
    for agent in agents_qs:
        hb = agent.last_heartbeat
        is_online = bool(hb and (now - hb).total_seconds() <= 120)
        if status_filter == "online" and not is_online:
            continue
        if status_filter == "offline" and is_online:
            continue
        comps = _build_agent_infra_components(agent, reg_set=set())
        rows.append(
            {
                "agent_name": agent.agent_name,
                "is_online": is_online,
                "status": "Online" if is_online else "Offline",
                "issue_count": Incident.objects.filter(agent=agent, is_active=True).count(),
                "target_count": RegisteredInfraTarget.objects.filter(agent=agent, is_active=True).count(),
                "database_count": len(comps["databases"]),
                "application_count": len(comps["applications"]),
                "service_count": len(comps["services"]),
                "last_heartbeat": hb,
                "infra_monitoring_enabled": bool(agent.infra_monitoring_enabled),
            }
        )
    context = {
        "instances": rows,
        "status_filter": status_filter,
        "show_removed": show_removed,
        "online_count": sum(1 for r in rows if r["is_online"]),
        "offline_count": sum(1 for r in rows if not r["is_online"]),
    }
    return render(request, "infra_instances.html", context)


@login_required(login_url='login')
@role_required(["Admin", "Operator", "Viewer"])
def infra_toggle_monitoring(request, agent_name):
    deny = _deny_if_missing_permission(request, PERM_INFRA_MANAGE)
    if deny is not None:
        return deny
    deny = _deny_if_no_agent_access(request, agent_name)
    if deny is not None:
        return deny
    agent = get_object_or_404(Agent, agent_name=agent_name)
    enabled = (request.GET.get("enabled") or "").strip()
    if enabled == "1":
        agent.infra_monitoring_enabled = True
    elif enabled == "0":
        agent.infra_monitoring_enabled = False
    agent.save(update_fields=["infra_monitoring_enabled", "updated_at"])
    next_url = (request.GET.get("next") or "").strip() or "/monitor/dashboard/"
    return redirect(next_url)


@login_required(login_url='login')
@role_required(["Admin", "Operator", "Viewer"])
def infra_instance_detail(request, agent_name):
    deny = _deny_if_no_agent_access(request, agent_name)
    if deny is not None:
        return deny
    agent = get_object_or_404(Agent, agent_name=agent_name)
    infra_action = (request.GET.get("infra_action") or "").strip().lower()
    if infra_action in {"remove", "restore"}:
        deny = _deny_if_missing_permission(request, PERM_INFRA_MANAGE)
        if deny is not None:
            return deny
        agent.infra_monitoring_enabled = infra_action == "restore"
        agent.save(update_fields=["infra_monitoring_enabled", "updated_at"])
        return redirect(f"/monitor/infra/instance/{agent_name}/")

    now = timezone.now()
    hb = agent.last_heartbeat
    is_online = bool(hb and (now - hb).total_seconds() <= 120)
    reg_set = set()
    for rt in RegisteredInfraTarget.objects.filter(agent=agent, is_active=True).values("target_type", "target_name", "target_subtype"):
        reg_set.add(
            (
                str(rt["target_type"] or "").strip().lower(),
                str(rt["target_name"] or "").strip().lower(),
                str(rt["target_subtype"] or "").strip().lower(),
            )
        )
    components = _build_agent_infra_components(agent, reg_set=reg_set)
    db_reg_index = {}
    for rt in RegisteredInfraTarget.objects.filter(agent=agent, is_active=True, target_type="database"):
        key = (str(rt.target_name or "").strip().lower(), str(rt.target_subtype or "").strip().lower())
        db_reg_index[key] = rt
    for db in components["databases"]:
        key = (str(db.get("name") or "").strip().lower(), str(db.get("subtype") or "").strip().lower())
        rt = db_reg_index.get(key)
        if not rt:
            continue
        details = rt.details or {}
        monitoring = details.get("monitoring", {}) if isinstance(details, dict) else {}
        linked_agent_name = str(monitoring.get("linked_agent_name") or "").strip()
        if linked_agent_name:
            db["monitor_agent_name"] = linked_agent_name
            db["monitor_mode"] = monitoring.get("mode") or ""

    active_issues = Incident.objects.filter(agent=agent, is_active=True).order_by("-start_time")[:30]
    context = {
        "agent": agent,
        "is_online": is_online,
        "infra_monitoring_enabled": bool(agent.infra_monitoring_enabled),
        "active_issues": active_issues,
        "databases": components["databases"],
        "applications": components["applications"],
        "services": components["services"],
        "registered_targets": RegisteredInfraTarget.objects.filter(agent=agent, is_active=True).order_by("target_type", "target_name"),
    }
    return render(request, "infra_instance_detail.html", context)


@login_required(login_url='login')
@role_required(["Admin", "Operator", "Viewer"])
def cloud_provider_placeholder(request, provider):
    provider_name = (provider or "").strip().upper()
    if provider_name not in {"AZURE", "AWS"}:
        return redirect("dashboard")
    provider_title = provider_name.title()
    accessible_ids = _accessible_cloud_account_ids_for_user(request.user, provider=provider_title)
    accounts = CloudAccount.objects.filter(provider=provider_title, id__in=accessible_ids).order_by("account_name")
    context = {
        "provider": provider_name,
        "accounts": accounts,
    }
    return render(request, "cloud_provider_placeholder.html", context)


def _cloud_discovery_interval_minutes():
    try:
        return max(0, int(os.getenv("ACTMON_CLOUD_DISCOVERY_INTERVAL_MINUTES", "30")))
    except Exception:
        return 30


def _run_cloud_auto_discovery(provider, discover_fn, force=False, account_id=None):
    now = timezone.now()
    interval_minutes = _cloud_discovery_interval_minutes()
    qs = CloudAccount.objects.filter(provider=provider, is_active=True).order_by("account_name")
    if account_id:
        qs = qs.filter(id=account_id)
    ran = 0
    errors = []
    for acc in qs:
        if not force:
            if not acc.auto_discovery_enabled:
                continue
            if interval_minutes > 0 and acc.last_discovery_at:
                elapsed = (now - acc.last_discovery_at).total_seconds()
                if elapsed < interval_minutes * 60:
                    continue
        try:
            discover_fn(acc)
            acc.last_discovery_at = now
            acc.save(update_fields=["last_discovery_at", "updated_at"])
            ran += 1
        except Exception as ex:
            errors.append(f"{acc.account_name}: {ex}")
    return {"ran": ran, "errors": errors, "interval_minutes": interval_minutes}


def _build_azure_clients_from_account(account):
    try:
        from azure.identity import ClientSecretCredential
        from azure.mgmt.resource import ResourceManagementClient
    except Exception as ex:
        raise RuntimeError(f"Azure SDK not available: {ex}")

    tenant_id = (account.azure_tenant_id or "").strip()
    subscription_id = (account.azure_subscription_id or "").strip()
    client_id = (account.azure_client_id or "").strip()
    client_secret = (account.azure_client_secret or "").strip()
    if not tenant_id or not subscription_id or not client_id or not client_secret:
        raise RuntimeError("Missing Azure credentials: Tenant ID, Subscription ID, Client ID, and Client Secret are required.")

    credential = ClientSecretCredential(tenant_id=tenant_id, client_id=client_id, client_secret=client_secret)
    resource_client = ResourceManagementClient(credential, subscription_id)
    return {
        "credential": credential,
        "subscription_id": subscription_id,
        "resource_client": resource_client,
    }


def _classify_azure_resource_type(type_name):
    t = str(type_name or "").lower()
    if "compute/virtualmachines" in t or "containerinstance" in t or "kubernetes" in t:
        return "instance"
    if "storageaccounts" in t or "/disks" in t:
        return "storage"
    if "sql/" in t or "database" in t or "postgresql" in t or "mysql" in t or "mariadb" in t:
        return "database"
    if "network/" in t or "loadbalancers" in t or "publicipaddresses" in t or "applicationgateways" in t:
        return "networking"
    if "blob" in t:
        return "object_storage"
    return "other"


def _estimate_azure_resource_cost_monthly(resource):
    meta = resource.metadata or {}
    override = meta.get("estimated_monthly_usd")
    if override is not None:
        try:
            return float(override), "metadata_override"
        except Exception:
            pass
    if resource.resource_type == "storage":
        rate = float(os.getenv("ACTMON_AZURE_STORAGE_GB_MONTH", "0.08"))
        return max(float(resource.size_gb or 0), 0.0) * rate, f"storage_rate_{rate}/gb"
    if resource.resource_type == "object_storage":
        rate = float(os.getenv("ACTMON_AZURE_OBJECT_STORAGE_GB_MONTH", "0.02"))
        return max(float(resource.size_gb or 0), 0.0) * rate, f"object_storage_rate_{rate}/gb"
    if resource.resource_type == "database":
        return float(os.getenv("ACTMON_AZURE_DATABASE_DEFAULT_MONTH", "280")), "database_default_rate"
    if resource.resource_type == "networking":
        return float(os.getenv("ACTMON_AZURE_NETWORK_DEFAULT_MONTH", "12")), "network_default_rate"
    if resource.resource_type == "instance":
        return float(os.getenv("ACTMON_AZURE_INSTANCE_DEFAULT_MONTH", "65")), "instance_default_rate"
    return float(os.getenv("ACTMON_AZURE_OTHER_DEFAULT_MONTH", "10")), "other_default_rate"


def _azure_auto_discover(account):
    if account.provider != "Azure":
        raise RuntimeError("Azure discovery can run only for Azure provider accounts.")
    clients = _build_azure_clients_from_account(account)
    subscription_id = clients["subscription_id"]
    resource_client = clients["resource_client"]

    AzureResource.objects.filter(cloud_account=account).delete()
    counters = {
        "subscription_id": subscription_id,
        "resources": 0,
        "instances": 0,
        "storage": 0,
        "database": 0,
        "networking": 0,
        "object_storage": 0,
        "other": 0,
        "regions": set(),
    }

    for res in resource_client.resources.list():
        rtype = _classify_azure_resource_type(getattr(res, "type", ""))
        region = str(getattr(res, "location", "") or "").strip()
        rg_name = ""
        rid = str(getattr(res, "id", "") or "")
        if rid:
            parts = [p for p in rid.split("/") if p]
            try:
                rg_idx = parts.index("resourceGroups")
                rg_name = parts[rg_idx + 1]
            except Exception:
                rg_name = ""
        AzureResource.objects.create(
            cloud_account=account,
            subscription_id=subscription_id,
            resource_group=rg_name,
            region=region,
            service_name=str(getattr(res, "type", "") or "").split("/")[0],
            resource_type=rtype,
            resource_name=str(getattr(res, "name", "") or rid),
            resource_id=rid,
            lifecycle_state="UNKNOWN",
            shape_or_tier=str((getattr(res, "sku", None) or {}).get("name") if isinstance(getattr(res, "sku", None), dict) else ""),
            size_gb=0,
            metadata={
                "kind": getattr(res, "kind", None),
                "resource_type_full": getattr(res, "type", ""),
                "tags": getattr(res, "tags", None),
            },
        )
        counters["resources"] += 1
        counter_key = "instances" if rtype == "instance" else rtype
        counters[counter_key] += 1
        if region:
            counters["regions"].add(region)

    counters["regions_count"] = len(counters["regions"])
    counters["regions"] = sorted(counters["regions"])
    return counters


def _fetch_azure_actual_cost_by_service(account, start_utc, end_utc):
    tenant_id = (account.azure_tenant_id or "").strip()
    subscription_id = (account.azure_subscription_id or "").strip()
    client_id = (account.azure_client_id or "").strip()
    client_secret = (account.azure_client_secret or "").strip()
    scopes = _azure_cost_scopes_for_account(account)
    if not tenant_id or not client_id or not client_secret:
        raise RuntimeError("Missing Azure credentials for cost API.")
    if not scopes:
        raise RuntimeError("Missing Azure subscription or billing scope for cost API.")

    time_from = start_utc.date().isoformat()
    time_to = end_utc.date().isoformat()
    query = {
        "type": "ActualCost",
        "timeframe": "Custom",
        "timePeriod": {"from": f"{time_from}T00:00:00Z", "to": f"{time_to}T23:59:59Z"},
        "dataset": {
            "granularity": "None",
            "aggregation": {"totalCost": {"name": "Cost", "function": "Sum"}},
            "grouping": [
                {"type": "Dimension", "name": "ServiceName"},
                {"type": "Dimension", "name": "ResourceLocation"},
            ],
        },
    }
    payload = None
    last_error = None
    preferred_error = None
    for scope in scopes:
        try:
            payload = _azure_cost_query_rest(
                tenant_id=tenant_id,
                client_id=client_id,
                client_secret=client_secret,
                scope=scope,
                body=query,
            )
            break
        except Exception as ex:
            last_error = ex
            msg = str(ex).lower()
            if ("rbacaccessdenied" in msg or "missing billing-scope rbac permission" in msg) and preferred_error is None:
                preferred_error = ex
            continue
    if payload is None:
        chosen = preferred_error or last_error
        raise RuntimeError(f"Azure Cost API query failed: {chosen}")

    props = payload.get("properties") if isinstance(payload, dict) else None
    if not isinstance(props, dict):
        props = payload if isinstance(payload, dict) else {}
    columns = [str((c or {}).get("name", "") or "") for c in (props.get("columns") or [])]
    idx_service = columns.index("ServiceName") if "ServiceName" in columns else None
    idx_region = columns.index("ResourceLocation") if "ResourceLocation" in columns else None
    idx_cost = columns.index("Cost") if "Cost" in columns else None
    merged = defaultdict(float)
    for row in (props.get("rows") or []):
        service = str(row[idx_service]) if idx_service is not None and idx_service < len(row) else "Unknown Service"
        region = str(row[idx_region]) if idx_region is not None and idx_region < len(row) else "Unknown Region"
        amount = float(row[idx_cost]) if idx_cost is not None and idx_cost < len(row) else 0.0
        merged[(service, region)] += amount
    rows = [{"service": s, "region": r, "amount": a, "currency": "USD"} for (s, r), a in merged.items()]
    rows.sort(key=lambda x: x["amount"], reverse=True)
    return {"rows": rows, "currency": "USD", "total": sum(x["amount"] for x in rows), "start": start_utc, "end": end_utc}


def _azure_cost_scopes_for_account(account):
    def _normalize_scope(raw):
        s = str(raw or "").strip().strip("'\"")
        if not s:
            return ""
        if s.lower().startswith("https://management.azure.com/"):
            s = "/" + s.split("https://management.azure.com/", 1)[1].lstrip("/")
        if not s.startswith("/"):
            s = "/" + s
        return s

    scopes = []
    notes = str(account.notes or "")
    explicit = []
    for m in re.finditer(r"(?im)\bazure_cost_scope\s*=\s*([^\r\n;]+)", notes):
        explicit.append(m.group(1).strip())
    for m in re.finditer(r"(?im)\bazure_cost_scopes\s*=\s*([^\r\n]+)", notes):
        tail = m.group(1).strip()
        explicit.extend([x.strip() for x in re.split(r"[,\s;]+", tail) if x.strip()])
    for s in explicit:
        n = _normalize_scope(s)
        if n:
            scopes.append(n)
    # Prefer subscription scope early so billing-scope RBAC gaps do not block
    # actual cost when subscription-level Cost Management access is available.
    sub = str(account.azure_subscription_id or "").strip()
    if sub:
        sub_scope = f"/subscriptions/{sub}"
        scopes.append(sub_scope)
    auto_discovered = _azure_discover_billing_scopes(account)
    for s in auto_discovered:
        n = _normalize_scope(s)
        if n:
            scopes.append(n)
    tenant_identifier_scope = _normalize_scope(getattr(account, "tenant_identifier", ""))
    if tenant_identifier_scope and tenant_identifier_scope.lower().startswith("/providers/microsoft.billing/"):
        scopes.append(tenant_identifier_scope)
    deduped = []
    seen = set()
    for s in scopes:
        k = s.lower()
        if k in seen:
            continue
        seen.add(k)
        deduped.append(s)
    return deduped


def _azure_discover_billing_scopes(account):
    """
    Best-effort discovery of billing scopes for Cost Management query.
    Returns zero or more scope paths like:
      /providers/Microsoft.Billing/billingAccounts/<id>/billingProfiles/<id>
    """
    if str(os.getenv("ACTMON_AZURE_COST_AUTO_DISCOVER_BILLING_SCOPE", "1")).strip() in {"0", "false", "False"}:
        return []

    tenant_id = (getattr(account, "azure_tenant_id", "") or "").strip()
    client_id = (getattr(account, "azure_client_id", "") or "").strip()
    client_secret = (getattr(account, "azure_client_secret", "") or "").strip()
    if not tenant_id or not client_id or not client_secret:
        return []

    try:
        import requests
        from azure.identity import ClientSecretCredential
    except Exception:
        return []

    try:
        cred = ClientSecretCredential(tenant_id=tenant_id, client_id=client_id, client_secret=client_secret)
        token = cred.get_token("https://management.azure.com/.default").token
    except Exception:
        return []

    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    timeout = max(int(os.getenv("ACTMON_AZURE_COST_DISCOVERY_TIMEOUT_SEC", "20")), 5)
    scopes = []
    seen = set()
    sub = (getattr(account, "azure_subscription_id", "") or "").strip()

    def _add_scope(scope_path):
        s = str(scope_path or "").strip()
        if not s:
            return
        if s.lower().startswith("https://management.azure.com/"):
            s = "/" + s.split("https://management.azure.com/", 1)[1].lstrip("/")
        if not s.startswith("/"):
            s = "/" + s
        k = s.lower()
        if k in seen:
            return
        seen.add(k)
        scopes.append(s)

    def _get_pages(url):
        out = []
        next_url = url
        # Keep bounded; billing APIs should return small lists.
        for _ in range(15):
            try:
                resp = requests.get(next_url, headers=headers, timeout=timeout)
            except Exception:
                break
            if resp.status_code >= 400:
                break
            try:
                payload = resp.json()
            except Exception:
                break
            vals = payload.get("value")
            if isinstance(vals, list):
                out.extend(vals)
            next_link = payload.get("nextLink")
            if not next_link:
                break
            next_url = next_link
        return out

    def _get_json(url):
        try:
            resp = requests.get(url, headers=headers, timeout=timeout)
        except Exception:
            return None
        if resp.status_code >= 400:
            return None
        try:
            return resp.json()
        except Exception:
            return None

    # For offers where billingAccounts listing is empty for this principal, billingProperty
    # often still reveals usable billing scope IDs.
    if sub:
        billing_prop = _get_json(
            f"https://management.azure.com/subscriptions/{sub}/providers/Microsoft.Billing/billingProperty/default?api-version=2024-04-01"
        )
        props = (billing_prop or {}).get("properties") if isinstance(billing_prop, dict) else None
        if isinstance(props, dict):
            for key, value in props.items():
                if not key.lower().endswith("id"):
                    continue
                v = str(value or "").strip()
                if "/providers/microsoft.billing/" in v.lower():
                    _add_scope(v)

    # Query billing accounts and nested billing profiles.
    for api_ver in ("2024-04-01", "2020-05-01"):
        billing_accounts = _get_pages(
            f"https://management.azure.com/providers/Microsoft.Billing/billingAccounts?api-version={api_ver}"
        )
        if not billing_accounts:
            continue
        for ba in billing_accounts:
            ba_id = str((ba or {}).get("id") or "").strip()
            if not ba_id:
                continue
            _add_scope(ba_id)
            profiles = _get_pages(
                f"https://management.azure.com{ba_id}/billingProfiles?api-version={api_ver}"
            )
            for bp in profiles:
                _add_scope((bp or {}).get("id"))
        if scopes:
            break

    # Prefer billing profile scopes over billing-account and subscription scopes.
    profile_scopes = [s for s in scopes if "/billingprofiles/" in s.lower()]
    account_scopes = [s for s in scopes if "/billingaccounts/" in s.lower() and s not in profile_scopes]
    return profile_scopes + account_scopes


def _azure_cost_query_rest(tenant_id, client_id, client_secret, scope, body):
    try:
        import requests
        from azure.identity import ClientSecretCredential
    except Exception as ex:
        raise RuntimeError(f"Azure REST query dependencies unavailable: {ex}")

    try:
        cred = ClientSecretCredential(tenant_id=tenant_id, client_id=client_id, client_secret=client_secret)
        token = cred.get_token("https://management.azure.com/.default").token
    except Exception as ex:
        raise RuntimeError(f"Azure authentication failed: {ex}")

    scope_path = str(scope or "").strip()
    if not scope_path.startswith("/"):
        scope_path = "/" + scope_path
    url = f"https://management.azure.com{scope_path}/providers/Microsoft.CostManagement/query?api-version=2023-03-01"
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    max_retries = max(int(os.getenv("ACTMON_AZURE_COST_MAX_RETRIES", "4")), 1)
    base_delay = max(float(os.getenv("ACTMON_AZURE_COST_RETRY_BASE_SECONDS", "1.0")), 0.2)
    last_error = None

    for attempt in range(max_retries):
        try:
            resp = requests.post(url, headers=headers, json=body, timeout=90)
        except Exception as ex:
            last_error = f"Azure Cost API HTTP request failed: {ex}"
            if attempt < max_retries - 1:
                time.sleep(base_delay * (2 ** attempt))
                continue
            raise RuntimeError(last_error)

        if resp.status_code < 400:
            try:
                return resp.json()
            except Exception as ex:
                raise RuntimeError(f"Azure Cost API returned non-JSON payload: {ex}")

        text = (resp.text or "").strip()
        if len(text) > 1200:
            text = text[:1200] + "..."
        hint = ""
        msg = text.lower()
        if "valid webdirect/airs offer type" in msg:
            hint = (
                " This subscription scope is unsupported for this offer. "
                "Provide billing scope in Azure account notes, e.g. "
                "azure_cost_scope=/providers/Microsoft.Billing/billingAccounts/<id>/billingProfiles/<id>"
            )
        elif "rbacaccessdenied" in msg or "does not have authorization to perform action" in msg:
            hint = (
                " Service principal is missing billing-scope RBAC permission. "
                "Grant Billing Reader (or equivalent Cost Management access) on the billing scope."
            )

        is_retryable = resp.status_code in {429, 500, 502, 503, 504}
        if is_retryable and attempt < max_retries - 1:
            retry_after = resp.headers.get("Retry-After")
            if retry_after and str(retry_after).isdigit():
                sleep_sec = max(int(retry_after), 1)
            else:
                sleep_sec = base_delay * (2 ** attempt) + random.uniform(0, 0.5)
            time.sleep(sleep_sec)
            continue

        last_error = f"Azure Cost API query failed at scope '{scope_path}': HTTP {resp.status_code}: {text}{hint}"
        break

    raise RuntimeError(last_error or "Azure Cost API query failed")


def _fetch_azure_actual_cost_by_component(account, start_utc, end_utc):
    tenant_id = (account.azure_tenant_id or "").strip()
    subscription_id = (account.azure_subscription_id or "").strip()
    client_id = (account.azure_client_id or "").strip()
    client_secret = (account.azure_client_secret or "").strip()
    scopes = _azure_cost_scopes_for_account(account)
    if not tenant_id or not client_id or not client_secret:
        raise RuntimeError("Missing Azure credentials for cost API.")
    if not scopes:
        raise RuntimeError("Missing Azure subscription or billing scope for cost API.")

    time_from = start_utc.date().isoformat()
    time_to = end_utc.date().isoformat()

    attempts = [("ResourceId", None), ("ResourceGroupName", "rg")]
    last_error = None
    preferred_error = None

    for scope in scopes:
        for component_dimension, fallback_kind in attempts:
            query = {
                "type": "ActualCost",
                "timeframe": "Custom",
                "timePeriod": {"from": f"{time_from}T00:00:00Z", "to": f"{time_to}T23:59:59Z"},
                "dataset": {
                    "granularity": "None",
                    "aggregation": {"totalCost": {"name": "Cost", "function": "Sum"}},
                    "grouping": [
                        {"type": "Dimension", "name": "ServiceName"},
                        {"type": "Dimension", "name": "ResourceLocation"},
                        {"type": "Dimension", "name": component_dimension},
                    ],
                },
            }
            try:
                payload = _azure_cost_query_rest(
                    tenant_id=tenant_id,
                    client_id=client_id,
                    client_secret=client_secret,
                    scope=scope,
                    body=query,
                )
            except Exception as ex:
                last_error = ex
                msg = str(ex).lower()
                if ("rbacaccessdenied" in msg or "missing billing-scope rbac permission" in msg) and preferred_error is None:
                    preferred_error = ex
                continue

            props = payload.get("properties") if isinstance(payload, dict) else None
            if not isinstance(props, dict):
                props = payload if isinstance(payload, dict) else {}
            columns = [str((c or {}).get("name", "") or "") for c in (props.get("columns") or [])]
            idx_service = columns.index("ServiceName") if "ServiceName" in columns else None
            idx_region = columns.index("ResourceLocation") if "ResourceLocation" in columns else None
            idx_component = columns.index(component_dimension) if component_dimension in columns else None
            idx_cost = columns.index("Cost") if "Cost" in columns else None
            rows = []
            for row in (props.get("rows") or []):
                service = str(row[idx_service]) if idx_service is not None and idx_service < len(row) else "Unknown Service"
                region = str(row[idx_region]) if idx_region is not None and idx_region < len(row) else "Unknown Region"
                component_raw = str(row[idx_component]) if idx_component is not None and idx_component < len(row) else ""
                if not component_raw:
                    component_raw = "(unattributed)"
                amount = float(row[idx_cost]) if idx_cost is not None and idx_cost < len(row) else 0.0
                rows.append(
                    {
                        "service": service,
                        "region": region,
                        "component_id": component_raw,
                        "component_kind": fallback_kind or "resource_id",
                        "amount": amount,
                        "currency": "USD",
                    }
                )
            rows.sort(key=lambda x: x["amount"], reverse=True)
            return {
                "rows": rows,
                "currency": "USD",
                "total": sum(x["amount"] for x in rows),
                "start": start_utc,
                "end": end_utc,
                "component_dimension": component_dimension,
            }

    raise RuntimeError(f"Azure Cost API component query failed: {preferred_error or last_error}")


@login_required(login_url='login')
@role_required(["Admin", "Operator", "Viewer"])
def azure_cloud_register(request):
    message = ""
    error = ""
    accessible_ids = _accessible_cloud_account_ids_for_user(request.user, provider="Azure")
    if request.method == "POST":
        action = (request.POST.get("action") or "").strip()
        manage_actions = {"register_account", "update_account_credentials", "delete_account"}
        discovery_actions = {"sync_account"}
        if action in manage_actions:
            deny = _deny_if_missing_permission(request, PERM_CLOUD_ACCOUNT_MANAGE)
            if deny is not None:
                return deny
        elif action in discovery_actions:
            deny = _deny_if_missing_permission(request, PERM_CLOUD_DISCOVERY)
            if deny is not None:
                return deny
        try:
            if action == "register_account":
                account_name = (request.POST.get("account_name") or "").strip()
                region = (request.POST.get("region") or "").strip()
                environment = (request.POST.get("environment") or "Development").strip()
                auth_mode = (request.POST.get("auth_mode") or "Service Principal").strip()
                azure_tenant_id = (request.POST.get("azure_tenant_id") or "").strip()
                azure_subscription_id = (request.POST.get("azure_subscription_id") or "").strip()
                azure_client_id = (request.POST.get("azure_client_id") or "").strip()
                azure_client_secret = (request.POST.get("azure_client_secret") or "").strip()
                auto_discover = (request.POST.get("auto_discover_azure") or "1") == "1"
                notes = (request.POST.get("notes") or "").strip()
                if not account_name:
                    raise ValueError("Account Name is required.")
                if not azure_tenant_id or not azure_subscription_id or not azure_client_id or not azure_client_secret:
                    raise ValueError("Tenant ID, Subscription ID, Client ID, and Client Secret are required.")
                acc = CloudAccount.objects.create(
                    provider="Azure",
                    account_name=account_name,
                    tenant_identifier=azure_subscription_id,
                    region=region,
                    environment=environment if environment in {"Production", "UAT", "Development"} else "Development",
                    auth_mode=auth_mode,
                    azure_tenant_id=azure_tenant_id,
                    azure_subscription_id=azure_subscription_id,
                    azure_client_id=azure_client_id,
                    azure_client_secret=azure_client_secret,
                    auto_discovery_enabled=auto_discover,
                    notes=notes,
                    is_active=True,
                )
                message = "Azure account registered."
                if auto_discover:
                    try:
                        d = _azure_auto_discover(acc)
                        message += (
                            f" Auto-discovered resources={d['resources']}, regions={d['regions_count']}, "
                            f"instances={d['instances']}, storage={d['storage']}, databases={d['database']}, networking={d['networking']}."
                        )
                    except Exception as discover_ex:
                        error = f"Auto-discovery failed: {discover_ex}"
            elif action == "sync_account":
                cloud_account_id = int(request.POST.get("cloud_account_id") or 0)
                if not cloud_account_id:
                    raise ValueError("Cloud account is required for sync.")
                if cloud_account_id not in accessible_ids:
                    raise ValueError("Cloud account is outside your scope.")
                acc = CloudAccount.objects.get(id=cloud_account_id, provider="Azure")
                d = _azure_auto_discover(acc)
                message = (
                    f"Discovery completed for {acc.account_name}: resources={d['resources']}, regions={d['regions_count']}, "
                    f"instances={d['instances']}, storage={d['storage']}, databases={d['database']}, networking={d['networking']}."
                )
            elif action == "update_account_credentials":
                cloud_account_id = int(request.POST.get("cloud_account_id") or 0)
                if not cloud_account_id:
                    raise ValueError("Cloud account is required.")
                if cloud_account_id not in accessible_ids:
                    raise ValueError("Cloud account is outside your scope.")
                acc = CloudAccount.objects.get(id=cloud_account_id, provider="Azure")
                acc.account_name = (request.POST.get("account_name") or acc.account_name).strip() or acc.account_name
                acc.region = (request.POST.get("region") or acc.region).strip()
                acc.environment = (request.POST.get("environment") or acc.environment).strip()
                if acc.environment not in {"Production", "UAT", "Development"}:
                    acc.environment = "Development"
                acc.auth_mode = (request.POST.get("auth_mode") or "Service Principal").strip() or "Service Principal"
                acc.azure_tenant_id = (request.POST.get("azure_tenant_id") or "").strip()
                acc.azure_subscription_id = (request.POST.get("azure_subscription_id") or "").strip()
                acc.azure_client_id = (request.POST.get("azure_client_id") or "").strip()
                acc.azure_client_secret = (request.POST.get("azure_client_secret") or "").strip()
                acc.tenant_identifier = acc.azure_subscription_id
                acc.notes = (request.POST.get("notes") or "").strip()
                acc.is_active = (request.POST.get("is_active") or "1") == "1"
                acc.auto_discovery_enabled = (request.POST.get("auto_discover_azure") or "1") == "1"
                acc.save()
                message = f"Updated Azure credentials for account '{acc.account_name}'."
                if (request.POST.get("auto_discover_azure") or "1") == "1":
                    try:
                        d = _azure_auto_discover(acc)
                        message += (
                            f" Discovery done: resources={d['resources']}, regions={d['regions_count']}, "
                            f"instances={d['instances']}, storage={d['storage']}, databases={d['database']}, networking={d['networking']}."
                        )
                    except Exception as discover_ex:
                        error = f"Credential update saved, but auto-discovery failed: {discover_ex}"
            elif action == "delete_account":
                cloud_account_id = int(request.POST.get("cloud_account_id") or 0)
                confirm_text = (request.POST.get("confirm_text") or "").strip().upper()
                if not cloud_account_id:
                    raise ValueError("Cloud account is required.")
                if confirm_text != "DELETE":
                    raise ValueError("Type DELETE to confirm account deletion.")
                if cloud_account_id not in accessible_ids:
                    raise ValueError("Cloud account is outside your scope.")
                acc = CloudAccount.objects.get(id=cloud_account_id, provider="Azure")
                account_name = acc.account_name
                acc.delete()
                message = f"Deleted Azure account '{account_name}'."
        except Exception as ex:
            error = str(ex)

    accounts = CloudAccount.objects.filter(provider="Azure", id__in=accessible_ids).order_by("account_name")
    context = {
        "message": message,
        "error": error,
        "accounts": accounts,
        "required_items": [
            "Tenant ID (Directory ID)",
            "Subscription ID",
            "Client ID (App Registration)",
            "Client Secret",
            "Optional: Default Region",
        ],
    }
    return render(request, "azure_cloud_register.html", context)


@login_required(login_url='login')
@role_required(["Admin", "Operator", "Viewer"])
def azure_cloud_inventory(request):
    account_id = (request.GET.get("account_id") or "").strip()
    auto_sync = (request.GET.get("auto_sync") or "").strip() == "1"
    accessible_ids = _accessible_cloud_account_ids_for_user(request.user, provider="Azure")
    account_id_int = int(account_id) if account_id.isdigit() else None
    if account_id_int and account_id_int not in accessible_ids:
        return HttpResponseForbidden("Insufficient permissions")
    sync_messages = []
    sync_errors = []
    auto_sync_result = _run_cloud_auto_discovery_scoped(
        "Azure",
        _azure_auto_discover,
        accessible_account_ids=accessible_ids,
        force=auto_sync,
        account_id=account_id_int,
    )
    if auto_sync and auto_sync_result["ran"] > 0:
        sync_messages.append(f"Auto-discovery completed for {auto_sync_result['ran']} Azure account(s).")
    sync_errors.extend(auto_sync_result["errors"])

    accounts = CloudAccount.objects.filter(provider="Azure", id__in=accessible_ids).order_by("account_name")
    resources = AzureResource.objects.select_related("cloud_account").filter(cloud_account_id__in=accessible_ids).order_by(
        "cloud_account__account_name", "region", "resource_group", "resource_type", "resource_name"
    )
    context = {
        "accounts": accounts,
        "resources": resources,
        "counts": {
            "accounts": accounts.count(),
            "regions": AzureResource.objects.filter(cloud_account_id__in=accessible_ids).values("region").distinct().count(),
            "instances": AzureResource.objects.filter(cloud_account_id__in=accessible_ids, resource_type="instance").count(),
            "storage": AzureResource.objects.filter(cloud_account_id__in=accessible_ids, resource_type="storage").count(),
            "databases": AzureResource.objects.filter(cloud_account_id__in=accessible_ids, resource_type="database").count(),
            "networking": AzureResource.objects.filter(cloud_account_id__in=accessible_ids, resource_type="networking").count(),
            "object_storage": AzureResource.objects.filter(cloud_account_id__in=accessible_ids, resource_type="object_storage").count(),
            "other": AzureResource.objects.filter(cloud_account_id__in=accessible_ids, resource_type="other").count(),
        },
        "sync_messages": sync_messages,
        "sync_errors": sync_errors,
    }
    return render(request, "azure_cloud_inventory.html", context)


@login_required(login_url='login')
@role_required(["Admin", "Operator", "Viewer"])
def azure_cloud_cost_dashboard(request):
    account_id = (request.GET.get("account_id") or "").strip()
    selected_region = (request.GET.get("region") or "").strip()
    selected_group = (request.GET.get("group") or "").strip()
    selected_service = (request.GET.get("service") or "").strip()
    auto_sync = (request.GET.get("auto_sync") or "").strip() == "1"
    accessible_ids = _accessible_cloud_account_ids_for_user(request.user, provider="Azure")
    account_id_int = int(account_id) if account_id.isdigit() else None
    if account_id_int and account_id_int not in accessible_ids:
        return HttpResponseForbidden("Insufficient permissions")
    # Default to actual billed cost to avoid flat-rate estimate confusion.
    actual_cost = (request.GET.get("actual_cost") or "1").strip() == "1"
    period_key = (request.GET.get("cost_period") or "last_30_days").strip()
    cost_window = _resolve_cost_window(period_key)
    period_factor = float(cost_window["days"]) / 30.0

    table_type = (request.GET.get("table_type") or "all").strip().lower()
    table_state = (request.GET.get("table_state") or "all").strip().lower()
    table_cost = (request.GET.get("table_cost") or "all").strip().lower()
    valid_type_filters = {"all", "instance", "storage", "database", "networking", "object_storage", "other"}
    valid_state_filters = {"all", "running", "stopped"}
    valid_cost_filters = {"all", "zero", "non_zero"}
    if table_type not in valid_type_filters:
        table_type = "all"
    if table_state not in valid_state_filters:
        table_state = "all"
    if table_cost not in valid_cost_filters:
        table_cost = "all"

    sync_messages = []
    sync_errors = []
    if auto_sync:
        auto_sync_result = _run_cloud_auto_discovery_scoped(
            "Azure",
            _azure_auto_discover,
            accessible_account_ids=accessible_ids,
            force=True,
            account_id=account_id_int,
        )
        if auto_sync_result["ran"] > 0:
            sync_messages.append(f"Auto-discovery completed for {auto_sync_result['ran']} Azure account(s).")
        sync_errors = list(auto_sync_result["errors"])

    resources_qs = AzureResource.objects.select_related("cloud_account").filter(cloud_account_id__in=accessible_ids)
    if account_id_int:
        resources_qs = resources_qs.filter(cloud_account_id=account_id_int)
    if selected_region:
        resources_qs = resources_qs.filter(region__iexact=selected_region)

    def _is_stopped(state_text):
        s = str(state_text or "").upper()
        return s in {"STOPPED", "STOPPING", "DEALLOCATED", "TERMINATED"}

    rows = []
    by_account = defaultdict(float)
    by_region = defaultdict(float)
    by_type = defaultdict(float)
    by_service = defaultdict(float)
    by_group = defaultdict(float)
    total_monthly = total_instance = total_storage = total_database = total_networking = total_object_storage = total_other = 0.0

    for r in resources_qs:
        cost, source = _estimate_azure_resource_cost_monthly(r)
        cost = float(max(cost, 0.0))
        total_monthly += cost
        by_account[(r.cloud_account_id, r.cloud_account.account_name)] += cost
        by_region[r.region or "Unknown Region"] += cost
        by_type[r.resource_type] += cost
        by_service[r.service_name or "Unknown Service"] += cost
        by_group[r.resource_group or "(no-resource-group)"] += cost
        if r.resource_type == "instance":
            total_instance += cost
        elif r.resource_type == "storage":
            total_storage += cost
        elif r.resource_type == "database":
            total_database += cost
        elif r.resource_type == "networking":
            total_networking += cost
        elif r.resource_type == "object_storage":
            total_object_storage += cost
        else:
            total_other += cost
        rows.append({"resource": r, "monthly_cost": cost, "cost_source": source})

    def _matches(row_obj):
        res = row_obj["resource"]
        if table_type != "all" and res.resource_type != table_type:
            return False
        if table_state == "running" and _is_stopped(res.lifecycle_state):
            return False
        if table_state == "stopped" and not _is_stopped(res.lifecycle_state):
            return False
        c = float(row_obj.get("monthly_cost") or 0.0)
        if table_cost == "zero" and c > 0:
            return False
        if table_cost == "non_zero" and c <= 0:
            return False
        return True

    rows.sort(key=lambda x: x["monthly_cost"], reverse=True)
    filtered_rows = [x for x in rows if _matches(x)]
    filtered_rows.sort(key=lambda x: x["monthly_cost"], reverse=True)

    top_accounts = sorted(
        [{"id": k[0], "name": k[1], "monthly_cost": v, "period_cost": v * period_factor} for k, v in by_account.items()],
        key=lambda x: x["monthly_cost"], reverse=True
    )
    top_regions = sorted(
        [{"name": k, "monthly_cost": v, "period_cost": v * period_factor} for k, v in by_region.items()],
        key=lambda x: x["monthly_cost"], reverse=True
    )
    by_service_rows = sorted(
        [{"name": k, "monthly_cost": v, "period_cost": v * period_factor} for k, v in by_service.items()],
        key=lambda x: x["monthly_cost"], reverse=True
    )
    by_group_rows = sorted(
        [{"name": k, "monthly_cost": v, "period_cost": v * period_factor} for k, v in by_group.items()],
        key=lambda x: x["monthly_cost"], reverse=True
    )[:30]
    group_scope_rows = [
        r for r in rows
        if not selected_group or str(r["resource"].resource_group or "(no-resource-group)").lower() == selected_group.lower()
    ]
    group_service_map = defaultdict(float)
    for row in group_scope_rows:
        sname = str(row["resource"].service_name or "Unknown Service")
        group_service_map[sname] += float(row.get("monthly_cost") or 0.0)
    group_service_rows = sorted(
        [{"name": k, "monthly_cost": v, "period_cost": v * period_factor} for k, v in group_service_map.items()],
        key=lambda x: x["monthly_cost"], reverse=True
    )
    service_scope_rows = [
        r for r in group_scope_rows
        if not selected_service or str(r["resource"].service_name or "").lower() == selected_service.lower()
    ]
    service_scope_rows.sort(key=lambda x: float(x.get("monthly_cost") or 0.0), reverse=True)
    selected_group_total_monthly = sum(float(r.get("monthly_cost") or 0.0) for r in group_scope_rows)
    selected_group_total_period = selected_group_total_monthly * period_factor

    stopped_no_cost_rows = [r for r in rows if r["resource"].resource_type == "instance" and _is_stopped(r["resource"].lifecycle_state) and r["monthly_cost"] <= 0]
    stopped_billed_rows = [r for r in rows if r["resource"].resource_type == "instance" and _is_stopped(r["resource"].lifecycle_state) and r["monthly_cost"] > 0]
    period_total = total_monthly * period_factor
    period_instance = total_instance * period_factor
    period_storage = total_storage * period_factor
    period_database = total_database * period_factor
    period_networking = total_networking * period_factor
    period_object_storage = total_object_storage * period_factor
    period_other = total_other * period_factor
    annual_run_rate = total_monthly * 12.0

    # Keep estimated values as fallback; only override when actual rows are available.
    est_period_total = period_total
    est_period_instance = period_instance
    est_period_storage = period_storage
    est_period_database = period_database
    est_period_networking = period_networking
    est_period_object_storage = period_object_storage
    est_period_other = period_other
    est_total_monthly = total_monthly

    actual_cost_rows = []
    actual_cost_total = None
    actual_cost_currency = "USD"
    actual_cost_errors = []
    actual_cost_window = ""
    actual_component_rows = []
    actual_component_errors = []
    actual_component_dimension = ""
    if actual_cost:
        targets = CloudAccount.objects.filter(provider="Azure", id__in=accessible_ids)
        if account_id_int:
            targets = targets.filter(id=account_id_int)
        merged = defaultdict(float)
        component_merged = defaultdict(float)
        rate_limited_accounts = set()
        for acc in targets:
            try:
                result = _fetch_azure_actual_cost_by_service(acc, cost_window["start_utc"], cost_window["end_utc"])
                for row in result["rows"]:
                    rgn = str(row.get("region") or "Unknown Region")
                    if selected_region and rgn.lower() != selected_region.lower():
                        continue
                    merged[(row["service"], rgn)] += float(row["amount"] or 0)
                actual_cost_currency = result.get("currency") or actual_cost_currency
            except Exception as ex:
                err = str(ex)
                actual_cost_errors.append(f"{acc.account_name}: {err}")
                if "HTTP 429" in err or "Too many requests" in err:
                    rate_limited_accounts.add(acc.id)
                    continue
            if acc.id in rate_limited_accounts:
                continue
            try:
                comp_result = _fetch_azure_actual_cost_by_component(acc, cost_window["start_utc"], cost_window["end_utc"])
                actual_component_dimension = comp_result.get("component_dimension") or actual_component_dimension
                for row in comp_result["rows"]:
                    rgn = str(row.get("region") or "Unknown Region")
                    if selected_region and rgn.lower() != selected_region.lower():
                        continue
                    service_name = str(row.get("service") or "Unknown Service")
                    component_id = str(row.get("component_id") or "(unattributed)")
                    component_kind = str(row.get("component_kind") or "resource_id")
                    component_merged[(service_name, rgn, component_id, component_kind)] += float(row.get("amount") or 0)
            except Exception as ex:
                actual_component_errors.append(f"{acc.account_name}: {ex}")
        actual_cost_rows = sorted(
            [{"service": k[0], "region": k[1], "amount": v, "currency": actual_cost_currency} for k, v in merged.items()],
            key=lambda x: x["amount"], reverse=True
        )
        actual_component_rows = sorted(
            [
                {
                    "service": k[0],
                    "region": k[1],
                    "component_id": k[2],
                    "component_kind": k[3],
                    "amount": v,
                    "currency": actual_cost_currency,
                }
                for k, v in component_merged.items()
            ],
            key=lambda x: x["amount"],
            reverse=True,
        )
        actual_cost_window = f"{local_label(cost_window['start_utc'], '%Y-%m-%d')} to {local_label(cost_window['end_utc'], '%Y-%m-%d')}"

        if actual_cost_rows:
            actual_cost_total = sum(x["amount"] for x in actual_cost_rows)
            actual_by_type = defaultdict(float)
            for row in actual_cost_rows:
                actual_by_type[_actual_cost_type_for_service("azure", row.get("service"))] += float(row.get("amount") or 0.0)
            period_total = float(actual_cost_total or 0.0)
            period_instance = float(actual_by_type.get("instance") or 0.0)
            period_storage = float(actual_by_type.get("storage") or 0.0)
            period_database = float(actual_by_type.get("database") or 0.0)
            period_networking = float(actual_by_type.get("networking") or 0.0)
            period_object_storage = float(actual_by_type.get("object_storage") or 0.0)
            period_other = float(actual_by_type.get("other") or 0.0)
            total_monthly = (period_total / max(float(cost_window["days"]), 1.0)) * 30.0
        else:
            period_total = est_period_total
            period_instance = est_period_instance
            period_storage = est_period_storage
            period_database = est_period_database
            period_networking = est_period_networking
            period_object_storage = est_period_object_storage
            period_other = est_period_other
            total_monthly = est_total_monthly
            if not actual_cost_errors:
                actual_cost_errors.append(
                    "No actual Azure cost rows returned for the selected scope and window; showing estimated totals."
                )
    else:
        period_total = total_monthly * period_factor
        period_instance = total_instance * period_factor
        period_storage = total_storage * period_factor
        period_database = total_database * period_factor
        period_networking = total_networking * period_factor
        period_object_storage = total_object_storage * period_factor
        period_other = total_other * period_factor

    # AI-style forecasting and optimization heuristics for AWS scope
    base_period_cost = total_monthly * period_factor
    if actual_cost_total is not None and actual_cost_total > 0:
        base_period_cost = float(actual_cost_total)
    daily_cost = base_period_cost / max(float(cost_window["days"]), 1.0)
    normalized_monthly_cost = daily_cost * 30.0
    top_service_share = 0.0
    if by_service_rows and total_monthly > 0:
        top_service_share = float(by_service_rows[0]["monthly_cost"] / max(total_monthly, 1e-9))
    storage_share = (total_storage / max(total_monthly, 1e-9)) if total_monthly > 0 else 0.0
    db_share = (total_database / max(total_monthly, 1e-9)) if total_monthly > 0 else 0.0
    risk_growth_pct = min(
        18.0,
        max(
            2.0,
            (top_service_share * 9.0)
            + (2.0 if len(stopped_billed_rows) > 0 else 0.0)
            + (1.5 if storage_share > 0.35 else 0.0)
            + (1.0 if db_share > 0.35 else 0.0),
        ),
    )
    monthly_growth = risk_growth_pct / 100.0
    forecast_rows = []
    running = normalized_monthly_cost
    for i in range(1, 7):
        running = running * (1.0 + monthly_growth)
        forecast_rows.append({"label": f"M+{i}", "projected_cost": running, "growth_pct": risk_growth_pct})
    forecast_annual = sum(r["projected_cost"] for r in forecast_rows[:6]) + (forecast_rows[-1]["projected_cost"] * 6 if forecast_rows else 0.0)

    stopped_billed_monthly = sum(float(r.get("monthly_cost") or 0.0) for r in stopped_billed_rows)
    top3_monthly = sum(float(x.get("monthly_cost") or 0.0) for x in filtered_rows[:3])
    potential_savings_monthly = 0.0
    ai_recommendations = []
    if stopped_billed_monthly > 0:
        save = stopped_billed_monthly * 0.70
        potential_savings_monthly += save
        ai_recommendations.append({
            "severity": "High",
            "area": "Stopped But Billed",
            "insight": f"{len(stopped_billed_rows)} stopped instance(s) still incur ~${stopped_billed_monthly:,.2f}/month.",
            "action": "Delete idle compute dependencies (EBS, EIP, snapshots) and cleanup unused reservations.",
            "saving_estimate": save,
        })
    if storage_share > 0.35:
        save = total_storage * 0.18
        potential_savings_monthly += save
        ai_recommendations.append({
            "severity": "Medium",
            "area": "Storage Heavy Mix",
            "insight": f"Storage is {storage_share * 100:.1f}% of monthly cost.",
            "action": "Apply lifecycle rules, move cold data to infrequent/archival tiers, and delete unattached volumes.",
            "saving_estimate": save,
        })
    if top_service_share > 0.55:
        save = top3_monthly * 0.12
        potential_savings_monthly += save
        top_service_name = by_service_rows[0]["name"] if by_service_rows else "Top service"
        ai_recommendations.append({
            "severity": "Medium",
            "area": "Service Concentration",
            "insight": f"{top_service_name} dominates at {top_service_share * 100:.1f}% of monthly scope cost.",
            "action": "Right-size top resources and schedule non-critical workloads to reduce runtime hours.",
            "saving_estimate": save,
        })
    if db_share > 0.35:
        save = total_database * 0.10
        potential_savings_monthly += save
        ai_recommendations.append({
            "severity": "Medium",
            "area": "Database Spend",
            "insight": f"Database contributes {db_share * 100:.1f}% of monthly scope cost.",
            "action": "Tune DB classes/storage/autoscaling and review backup retention policy.",
            "saving_estimate": save,
        })
    if not ai_recommendations:
        ai_recommendations.append({
            "severity": "Info",
            "area": "Stable Cost Profile",
            "insight": "No strong cost outlier in selected scope.",
            "action": "Track forecast vs actual weekly and tune top 5 resources by trend.",
            "saving_estimate": 0.0,
        })

    def _rec_resource_hint(area_name):
        if area_name == "Stopped But Billed":
            src = stopped_billed_rows
        elif area_name == "Storage Heavy Mix":
            src = [x for x in filtered_rows if x["resource"].resource_type == "storage"]
        elif area_name in {"Service Concentration", "Cost Concentration"}:
            src = filtered_rows
        elif area_name == "Database Spend":
            src = [x for x in filtered_rows if x["resource"].resource_type == "database"]
        else:
            src = filtered_rows
        top_names = [x["resource"].resource_name for x in sorted(src, key=lambda y: float(y.get("monthly_cost") or 0), reverse=True)[:3]]
        if not top_names:
            return "No specific resource identified"
        if len(src) > len(top_names):
            return f"{', '.join(top_names)} (+{len(src) - len(top_names)} more)"
        return ", ".join(top_names)

    for rec in ai_recommendations:
        rec["affected_resources"] = _rec_resource_hint(rec.get("area"))

    ai_targets = []
    for row in filtered_rows[:8]:
        monthly = float(row.get("monthly_cost") or 0.0)
        if monthly <= 0:
            continue
        r = row["resource"]
        hint = "Review rightsizing"
        if r.resource_type == "instance":
            hint = "Check instance family/size, schedule, and savings plan fit"
        elif r.resource_type == "storage":
            hint = "Tune storage tier/lifecycle and cleanup unattached volumes"
        elif r.resource_type == "database":
            hint = "Tune DB class/storage/autoscaling"
        ai_targets.append({
            "resource_name": r.resource_name,
            "service": r.service_name or "-",
            "resource_group": r.cloud_account.account_name,
            "region": r.region or "-",
            "monthly_cost": monthly,
            "optimization_hint": hint,
            "possible_reduction_pct": 8 if r.resource_type in {"instance", "database"} else 12,
        })

    period_total_value = total_monthly * period_factor

    # AI-style forecasting and optimization heuristics based on selected scope
    base_period_cost = period_total_value
    if actual_cost_total is not None and actual_cost_total > 0:
        base_period_cost = float(actual_cost_total)
    daily_cost = base_period_cost / max(float(cost_window["days"]), 1.0)
    normalized_monthly_cost = daily_cost * 30.0
    top_service_share = 0.0
    if by_service_rows and total_monthly > 0:
        top_service_share = float(by_service_rows[0]["monthly_cost"] / max(total_monthly, 1e-9))
    storage_share = (total_storage / max(total_monthly, 1e-9)) if total_monthly > 0 else 0.0
    db_share = (total_database / max(total_monthly, 1e-9)) if total_monthly > 0 else 0.0
    risk_growth_pct = min(
        18.0,
        max(
            2.0,
            (top_service_share * 9.0)
            + (2.0 if len(stopped_billed_rows) > 0 else 0.0)
            + (1.5 if storage_share > 0.35 else 0.0)
            + (1.0 if db_share > 0.35 else 0.0),
        ),
    )
    monthly_growth = risk_growth_pct / 100.0
    forecast_rows = []
    running = normalized_monthly_cost
    for i in range(1, 7):
        running = running * (1.0 + monthly_growth)
        forecast_rows.append(
            {
                "label": f"M+{i}",
                "projected_cost": running,
                "growth_pct": risk_growth_pct,
            }
        )
    forecast_annual = sum(r["projected_cost"] for r in forecast_rows[:6]) + (forecast_rows[-1]["projected_cost"] * 6 if forecast_rows else 0.0)

    stopped_billed_monthly = sum(float(r.get("monthly_cost") or 0.0) for r in stopped_billed_rows)
    top3_monthly = sum(float(x.get("monthly_cost") or 0.0) for x in filtered_rows[:3])
    potential_savings_monthly = 0.0
    ai_recommendations = []

    if stopped_billed_monthly > 0:
        save = stopped_billed_monthly * 0.70
        potential_savings_monthly += save
        ai_recommendations.append({
            "severity": "High",
            "area": "Stopped But Billed",
            "insight": f"{len(stopped_billed_rows)} stopped instance(s) still incur ~${stopped_billed_monthly:,.2f}/month.",
            "action": "Deallocate/delete idle compute, detach unused disks/public IPs, validate backup retention.",
            "saving_estimate": save,
        })
    if storage_share > 0.35:
        save = total_storage * 0.18
        potential_savings_monthly += save
        ai_recommendations.append({
            "severity": "Medium",
            "area": "Storage Heavy Mix",
            "insight": f"Storage is {storage_share * 100:.1f}% of monthly cost.",
            "action": "Move cold data to archive tiers, delete unattached disks, enforce snapshot lifecycle.",
            "saving_estimate": save,
        })
    if top_service_share > 0.55:
        save = top3_monthly * 0.12
        potential_savings_monthly += save
        top_service_name = by_service_rows[0]["name"] if by_service_rows else "Top service"
        ai_recommendations.append({
            "severity": "Medium",
            "area": "Service Concentration",
            "insight": f"{top_service_name} dominates at {top_service_share * 100:.1f}% of monthly scope cost.",
            "action": "Right-size top resources and schedule non-critical workloads to reduce peak capacity.",
            "saving_estimate": save,
        })
    if db_share > 0.35:
        save = total_database * 0.10
        potential_savings_monthly += save
        ai_recommendations.append({
            "severity": "Medium",
            "area": "Database Spend",
            "insight": f"Database contributes {db_share * 100:.1f}% of monthly scope cost.",
            "action": "Review DB SKU/compute tier, autopause options, and storage redundancy settings.",
            "saving_estimate": save,
        })
    if not ai_recommendations:
        ai_recommendations.append({
            "severity": "Info",
            "area": "Stable Cost Profile",
            "insight": "No strong cost outlier in selected scope.",
            "action": "Track forecast vs. actual weekly and tune top 5 resources by month-over-month growth.",
            "saving_estimate": 0.0,
        })

    def _rec_resource_hint(area_name):
        if area_name == "Stopped But Billed":
            src = stopped_billed_rows
        elif area_name == "Storage Heavy Mix":
            src = [x for x in filtered_rows if x["resource"].resource_type == "storage"]
        elif area_name in {"Service Concentration", "Cost Concentration"}:
            src = filtered_rows
        elif area_name == "Database Spend":
            src = [x for x in filtered_rows if x["resource"].resource_type == "database"]
        else:
            src = filtered_rows
        top_names = [x["resource"].resource_name for x in sorted(src, key=lambda y: float(y.get("monthly_cost") or 0), reverse=True)[:3]]
        if not top_names:
            return "No specific resource identified"
        if len(src) > len(top_names):
            return f"{', '.join(top_names)} (+{len(src) - len(top_names)} more)"
        return ", ".join(top_names)

    for rec in ai_recommendations:
        rec["affected_resources"] = _rec_resource_hint(rec.get("area"))

    ai_targets = []
    for row in filtered_rows[:8]:
        monthly = float(row.get("monthly_cost") or 0.0)
        if monthly <= 0:
            continue
        r = row["resource"]
        hint = "Review rightsizing"
        if r.resource_type == "instance":
            hint = "Check VM size, uptime schedule, and reservation options"
        elif r.resource_type == "storage":
            hint = "Review tier/lifecycle and unattached volumes"
        elif r.resource_type == "database":
            hint = "Tune DB tier/compute and backup redundancy"
        ai_targets.append({
            "resource_name": r.resource_name,
            "service": r.service_name or "-",
            "resource_group": r.resource_group or "-",
            "region": r.region or "-",
            "monthly_cost": monthly,
            "optimization_hint": hint,
            "possible_reduction_pct": 8 if r.resource_type in {"instance", "database"} else 12,
        })

    actual_top_resources = []
    if actual_cost and actual_component_rows:
        azure_index = {
            (str(r.resource_id or "").strip().lower()): r
            for r in resources_qs
            if str(r.resource_id or "").strip()
        }
        for row in actual_component_rows:
            component_kind = str(row.get("component_kind") or "")
            component_id = str(row.get("component_id") or "").strip()
            if component_kind != "resource_id" or not component_id:
                continue
            matched = azure_index.get(component_id.lower())
            actual_top_resources.append(
                {
                    "service": row.get("service") or "Unknown Service",
                    "region": row.get("region") or "Unknown Region",
                    "resource_id": component_id,
                    "resource_name": (matched.resource_name if matched else component_id),
                    "resource_group": (matched.resource_group if matched else "-"),
                    "resource_type": (matched.resource_type if matched else "other"),
                    "lifecycle_state": (matched.lifecycle_state if matched else "UNKNOWN"),
                    "shape_or_tier": (matched.shape_or_tier if matched else "-"),
                    "amount": float(row.get("amount") or 0.0),
                }
            )
        actual_top_resources.sort(key=lambda x: x["amount"], reverse=True)

    selected_account_id = account_id_int
    selected_account = CloudAccount.objects.filter(id=selected_account_id, provider="Azure", id__in=accessible_ids).first() if selected_account_id else None
    accounts = CloudAccount.objects.filter(provider="Azure", id__in=accessible_ids).order_by("account_name")
    context = {
        "accounts": accounts,
        "selected_account_id": selected_account_id,
        "selected_account": selected_account,
        "selected_region": selected_region,
        "selected_group": selected_group,
        "selected_service": selected_service,
        "cost_period_key": cost_window["key"],
        "cost_period_label": cost_window["label"],
        "cost_days": cost_window["days"],
        "table_type": table_type,
        "table_state": table_state,
        "table_cost": table_cost,
        "top_accounts": top_accounts,
        "top_regions": top_regions,
        "by_service_rows": by_service_rows,
        "by_group_rows": by_group_rows,
        "group_service_rows": group_service_rows,
        "selected_group_total_monthly": selected_group_total_monthly,
        "selected_group_total_period": selected_group_total_period,
        "group_scope_rows": group_scope_rows[:500],
        "service_scope_rows": service_scope_rows[:500],
        "by_type": [{"name": k, "monthly_cost": v} for k, v in sorted(by_type.items())],
        "total_monthly": total_monthly,
        "annual_run_rate": total_monthly * 12.0,
        "period_total": period_total,
        "period_instance": period_instance,
        "period_storage": period_storage,
        "period_database": period_database,
        "period_networking": period_networking,
        "period_object_storage": period_object_storage,
        "period_other": period_other,
        "ai_base_period_cost": base_period_cost,
        "ai_daily_cost": daily_cost,
        "ai_normalized_monthly": normalized_monthly_cost,
        "ai_risk_growth_pct": risk_growth_pct,
        "ai_forecast_rows": forecast_rows,
        "ai_forecast_annual": forecast_annual,
        "ai_recommendations": ai_recommendations,
        "ai_targets": ai_targets,
        "ai_potential_savings_monthly": potential_savings_monthly,
        "resource_rows_full": filtered_rows[:500],
        "top_resources": filtered_rows[:20],
        "resource_count": len(rows),
        "filtered_resource_count": len(filtered_rows),
        "stopped_no_cost_rows": stopped_no_cost_rows[:200],
        "stopped_billed_rows": stopped_billed_rows[:200],
        "sync_messages": sync_messages,
        "sync_errors": sync_errors,
        "actual_cost": actual_cost,
        "actual_cost_rows": actual_cost_rows,
        "actual_cost_total": actual_cost_total,
        "actual_cost_currency": actual_cost_currency,
        "actual_cost_window": actual_cost_window,
        "actual_cost_errors": actual_cost_errors,
        "actual_component_rows": actual_component_rows[:200],
        "actual_component_errors": actual_component_errors,
        "actual_component_dimension": actual_component_dimension,
        "actual_top_resources": actual_top_resources[:50],
        "no_discovery_data": len(rows) == 0,
    }
    return render(request, "azure_cloud_cost.html", context)


@login_required(login_url='login')
@role_required(["Admin", "Operator", "Viewer"])
def oracle_cloud_register(request):
    message = ""
    error = ""
    accessible_ids = _accessible_cloud_account_ids_for_user(request.user, provider="Oracle")

    if request.method == "POST":
        action = (request.POST.get("action") or "").strip()
        manage_actions = {"register_account", "add_tenancy", "add_compartment", "add_resource", "update_account_credentials", "delete_account"}
        discovery_actions = {"sync_account"}
        if action in manage_actions:
            deny = _deny_if_missing_permission(request, PERM_CLOUD_ACCOUNT_MANAGE)
            if deny is not None:
                return deny
        elif action in discovery_actions:
            deny = _deny_if_missing_permission(request, PERM_CLOUD_DISCOVERY)
            if deny is not None:
                return deny
        try:
            if action == "register_account":
                account_name = (request.POST.get("account_name") or "").strip()
                tenant_identifier = (request.POST.get("tenant_identifier") or "").strip()
                region = (request.POST.get("region") or "").strip()
                environment = (request.POST.get("environment") or "Development").strip()
                auth_mode = (request.POST.get("auth_mode") or "API Key").strip()
                oci_user_ocid = (request.POST.get("oci_user_ocid") or "").strip()
                oci_fingerprint = (request.POST.get("oci_fingerprint") or "").strip()
                oci_private_key_path = (request.POST.get("oci_private_key_path") or "").strip()
                oci_private_key_content = (request.POST.get("oci_private_key_content") or "").strip()
                oci_passphrase = (request.POST.get("oci_passphrase") or "").strip()
                auto_discover = (request.POST.get("auto_discover_oracle") or "").strip() == "1"
                notes = (request.POST.get("notes") or "").strip()
                if not account_name:
                    raise ValueError("Account Name is required.")
                account = CloudAccount.objects.create(
                    provider="Oracle",
                    account_name=account_name,
                    tenant_identifier=tenant_identifier,
                    region=region,
                    environment=environment if environment in {"Production", "UAT", "Development"} else "Development",
                    auth_mode=auth_mode,
                    oci_user_ocid=oci_user_ocid,
                    oci_fingerprint=oci_fingerprint,
                    oci_private_key_path=oci_private_key_path,
                    oci_private_key_content=oci_private_key_content,
                    oci_passphrase=oci_passphrase,
                    auto_discovery_enabled=auto_discover,
                    notes=notes,
                    is_active=True,
                )
                message = "Oracle cloud account registered."
                if auto_discover:
                    try:
                        d = _oracle_auto_discover(account)
                        message += (
                            f" Auto-discovered tenancy '{d['tenancy']}', compartments={d['compartments']}, "
                            f"instances={d['instances']}, storage={d['storage']}, databases={d['databases']}, networking={d['networking']}, regions={d['regions_scanned']}."
                        )
                        if account.region:
                            message += f" Region auto-set to '{account.region}'."
                    except Exception as discover_ex:
                        error = f"Auto-discovery failed: {discover_ex}"
            elif action == "add_tenancy":
                cloud_account_id = int(request.POST.get("cloud_account_id") or 0)
                tenancy_name = (request.POST.get("tenancy_name") or "").strip()
                tenancy_ocid = (request.POST.get("tenancy_ocid") or "").strip()
                home_region = (request.POST.get("home_region") or "").strip()
                auto_discover = (request.POST.get("auto_discover_oracle") or "").strip() == "1"
                if not cloud_account_id or not tenancy_name:
                    raise ValueError("Cloud account and tenancy name are required.")
                if cloud_account_id not in accessible_ids:
                    raise ValueError("Cloud account is outside your scope.")
                acc = CloudAccount.objects.get(id=cloud_account_id, provider="Oracle")
                tenancy_obj = OracleTenancy.objects.create(
                    cloud_account=acc,
                    tenancy_name=tenancy_name,
                    tenancy_ocid=tenancy_ocid,
                    home_region=home_region,
                )
                message = "Tenancy added."
                if auto_discover and tenancy_ocid:
                    try:
                        d = _oracle_auto_discover(acc, tenancy_obj=tenancy_obj)
                        message += (
                            f" Auto-discovered compartments={d['compartments']}, instances={d['instances']}, "
                            f"storage={d['storage']}, databases={d['databases']}, networking={d['networking']}, regions={d['regions_scanned']}."
                        )
                        if acc.region:
                            message += f" Region auto-set to '{acc.region}'."
                    except Exception as discover_ex:
                        error = f"Auto-discovery failed: {discover_ex}"
            elif action == "add_compartment":
                tenancy_id = int(request.POST.get("tenancy_id") or 0)
                compartment_name = (request.POST.get("compartment_name") or "").strip()
                compartment_ocid = (request.POST.get("compartment_ocid") or "").strip()
                parent_compartment = (request.POST.get("parent_compartment") or "root").strip()
                lifecycle_state = (request.POST.get("lifecycle_state") or "ACTIVE").strip()
                if not tenancy_id or not compartment_name:
                    raise ValueError("Tenancy and compartment name are required.")
                tenancy = OracleTenancy.objects.get(id=tenancy_id)
                OracleCompartment.objects.create(
                    tenancy=tenancy,
                    compartment_name=compartment_name,
                    compartment_ocid=compartment_ocid,
                    parent_compartment=parent_compartment or "root",
                    lifecycle_state=lifecycle_state or "ACTIVE",
                )
                message = "Compartment added."
            elif action == "add_resource":
                compartment_id = int(request.POST.get("compartment_id") or 0)
                resource_type = (request.POST.get("resource_type") or "instance").strip()
                resource_name = (request.POST.get("resource_name") or "").strip()
                resource_ocid = (request.POST.get("resource_ocid") or "").strip()
                lifecycle_state = (request.POST.get("resource_state") or "").strip()
                shape_or_tier = (request.POST.get("shape_or_tier") or "").strip()
                size_gb = float(request.POST.get("size_gb") or 0)
                if not compartment_id or not resource_name:
                    raise ValueError("Compartment and resource name are required.")
                compartment = OracleCompartment.objects.get(id=compartment_id)
                allowed_resource_types = {"instance", "storage", "database", "networking", "object_storage", "other"}
                OracleResource.objects.create(
                    compartment=compartment,
                    resource_type=resource_type if resource_type in allowed_resource_types else "other",
                    resource_name=resource_name,
                    resource_ocid=resource_ocid,
                    lifecycle_state=lifecycle_state or "RUNNING",
                    shape_or_tier=shape_or_tier,
                    size_gb=size_gb,
                )
                message = "Resource added."
            elif action == "sync_account":
                cloud_account_id = int(request.POST.get("cloud_account_id") or 0)
                if not cloud_account_id:
                    raise ValueError("Cloud account is required for sync.")
                if cloud_account_id not in accessible_ids:
                    raise ValueError("Cloud account is outside your scope.")
                acc = CloudAccount.objects.get(id=cloud_account_id, provider="Oracle")
                d = _oracle_auto_discover(acc)
                message = (
                    f"Discovery completed for {acc.account_name}: tenancy='{d['tenancy']}', compartments={d['compartments']}, "
                    f"instances={d['instances']}, storage={d['storage']}, databases={d['databases']}, networking={d['networking']}, regions={d['regions_scanned']}."
                )
            elif action == "update_account_credentials":
                cloud_account_id = int(request.POST.get("cloud_account_id") or 0)
                if not cloud_account_id:
                    raise ValueError("Cloud account is required.")
                if cloud_account_id not in accessible_ids:
                    raise ValueError("Cloud account is outside your scope.")
                acc = CloudAccount.objects.get(id=cloud_account_id, provider="Oracle")
                acc.account_name = (request.POST.get("account_name") or acc.account_name).strip() or acc.account_name
                acc.tenant_identifier = (request.POST.get("tenant_identifier") or "").strip()
                posted_region = (request.POST.get("region") or "").strip()
                if posted_region:
                    acc.region = posted_region
                acc.environment = (request.POST.get("environment") or acc.environment).strip()
                if acc.environment not in {"Production", "UAT", "Development"}:
                    acc.environment = "Development"
                acc.auth_mode = (request.POST.get("auth_mode") or acc.auth_mode).strip() or "API Key"
                acc.oci_user_ocid = (request.POST.get("oci_user_ocid") or "").strip()
                acc.oci_fingerprint = (request.POST.get("oci_fingerprint") or "").strip()
                acc.oci_private_key_path = (request.POST.get("oci_private_key_path") or "").strip()
                acc.oci_private_key_content = (request.POST.get("oci_private_key_content") or "").strip()
                acc.oci_passphrase = (request.POST.get("oci_passphrase") or "").strip()
                acc.notes = (request.POST.get("notes") or "").strip()
                acc.is_active = (request.POST.get("is_active") or "1") == "1"
                acc.auto_discovery_enabled = (request.POST.get("auto_discover_oracle") or "").strip() == "1"
                acc.save()
                message = f"Updated credentials for account '{acc.account_name}'."
                if (request.POST.get("auto_discover_oracle") or "").strip() == "1":
                    try:
                        d = _oracle_auto_discover(acc)
                        message += (
                            f" Auto-discovered tenancy='{d['tenancy']}', compartments={d['compartments']}, "
                            f"instances={d['instances']}, storage={d['storage']}, databases={d['databases']}, networking={d['networking']}, regions={d['regions_scanned']}."
                        )
                    except Exception as discover_ex:
                        error = f"Credential update saved, but auto-discovery failed: {discover_ex}"
            elif action == "delete_account":
                cloud_account_id = int(request.POST.get("cloud_account_id") or 0)
                confirm_text = (request.POST.get("confirm_text") or "").strip().upper()
                if not cloud_account_id:
                    raise ValueError("Cloud account is required.")
                if confirm_text != "DELETE":
                    raise ValueError("Type DELETE to confirm account deletion.")
                if cloud_account_id not in accessible_ids:
                    raise ValueError("Cloud account is outside your scope.")
                acc = CloudAccount.objects.get(id=cloud_account_id, provider="Oracle")
                tenancies_qs = OracleTenancy.objects.filter(cloud_account=acc)
                tenancies_count = tenancies_qs.count()
                compartments_count = OracleCompartment.objects.filter(tenancy__in=tenancies_qs).count()
                resources_count = OracleResource.objects.filter(compartment__tenancy__in=tenancies_qs).count()
                account_name = acc.account_name
                # Cascades to tenancies -> compartments -> resources
                acc.delete()
                message = (
                    f"Deleted account '{account_name}' and linked records: "
                    f"tenancies={tenancies_count}, compartments={compartments_count}, resources={resources_count}."
                )
        except Exception as ex:
            error = str(ex)

    accounts = CloudAccount.objects.filter(provider="Oracle", id__in=accessible_ids).order_by("account_name")
    tenancies = OracleTenancy.objects.select_related("cloud_account").filter(cloud_account_id__in=accessible_ids).order_by("tenancy_name")
    compartments = OracleCompartment.objects.select_related("tenancy").filter(tenancy__cloud_account_id__in=accessible_ids).order_by("compartment_name")

    context = {
        "message": message,
        "error": error,
        "accounts": accounts,
        "tenancies": tenancies,
        "compartments": compartments,
    }
    return render(request, "oracle_cloud_register.html", context)


@login_required(login_url='login')
@role_required(["Admin", "Operator", "Viewer"])
def oracle_cloud_inventory(request):
    account_id = (request.GET.get("account_id") or "").strip()
    auto_sync = (request.GET.get("auto_sync") or "").strip() == "1"
    accessible_ids = _accessible_cloud_account_ids_for_user(request.user, provider="Oracle")
    account_id_int = int(account_id) if account_id.isdigit() else None
    if account_id_int and account_id_int not in accessible_ids:
        return HttpResponseForbidden("Insufficient permissions")
    sync_messages = []
    sync_errors = []
    auto_sync_result = _run_cloud_auto_discovery_scoped(
        "Oracle",
        _oracle_auto_discover,
        accessible_account_ids=accessible_ids,
        force=auto_sync,
        account_id=account_id_int,
    )
    if auto_sync and auto_sync_result["ran"] > 0:
        sync_messages.append(f"Auto-discovery completed for {auto_sync_result['ran']} Oracle account(s).")
    sync_errors.extend(auto_sync_result["errors"])

    tenancies = (
        OracleTenancy.objects
        .select_related("cloud_account")
        .prefetch_related("compartments__resources")
        .filter(cloud_account_id__in=accessible_ids)
        .order_by("tenancy_name")
    )
    context = {
        "tenancies": tenancies,
        "counts": {
            "tenancies": OracleTenancy.objects.filter(cloud_account_id__in=accessible_ids).count(),
            "compartments": OracleCompartment.objects.filter(tenancy__cloud_account_id__in=accessible_ids).count(),
            "instances": OracleResource.objects.filter(compartment__tenancy__cloud_account_id__in=accessible_ids, resource_type="instance").count(),
            "storage": OracleResource.objects.filter(compartment__tenancy__cloud_account_id__in=accessible_ids, resource_type="storage").count(),
            "databases": OracleResource.objects.filter(compartment__tenancy__cloud_account_id__in=accessible_ids, resource_type="database").count(),
            "networking": OracleResource.objects.filter(compartment__tenancy__cloud_account_id__in=accessible_ids, resource_type="networking").count(),
            "object_storage": OracleResource.objects.filter(compartment__tenancy__cloud_account_id__in=accessible_ids, resource_type="object_storage").count(),
            "other": OracleResource.objects.filter(compartment__tenancy__cloud_account_id__in=accessible_ids, resource_type="other").count(),
        },
        "sync_messages": sync_messages,
        "sync_errors": sync_errors,
    }
    return render(request, "oracle_cloud_inventory.html", context)


@login_required(login_url='login')
@role_required(["Admin", "Operator", "Viewer"])
def oracle_cloud_drilldown(request):
    accessible_ids = _accessible_cloud_account_ids_for_user(request.user, provider="Oracle")
    tenancies = (
        OracleTenancy.objects
        .select_related("cloud_account")
        .prefetch_related("compartments")
        .filter(cloud_account_id__in=accessible_ids)
        .order_by("tenancy_name")
    )
    context = {
        "tenancies": tenancies,
        "counts": {
            "tenancies": OracleTenancy.objects.filter(cloud_account_id__in=accessible_ids).count(),
            "compartments": OracleCompartment.objects.filter(tenancy__cloud_account_id__in=accessible_ids).count(),
        },
    }
    return render(request, "oracle_cloud_drilldown.html", context)


def _estimate_oracle_resource_cost_monthly(resource):
    metadata = resource.metadata or {}
    override = metadata.get("estimated_monthly_usd")
    if override is not None:
        try:
            return float(override), "metadata_override"
        except (TypeError, ValueError):
            pass

    if resource.resource_type == "storage":
        storage_rate = float(os.getenv("ACTMON_COST_STORAGE_GB_MONTH", "0.025"))
        return max(float(resource.size_gb or 0), 0.0) * storage_rate, f"storage_rate_{storage_rate}/gb"
    if resource.resource_type == "object_storage":
        object_storage_rate = float(os.getenv("ACTMON_COST_OBJECT_STORAGE_GB_MONTH", "0.025"))
        return max(float(resource.size_gb or 0), 0.0) * object_storage_rate, f"object_storage_rate_{object_storage_rate}/gb"
    if resource.resource_type == "networking":
        name = str(resource.resource_name or "").lower()
        tier = str(resource.shape_or_tier or "").lower()
        if "loadbalancer" in name or "load balancer" in name or "lb" in tier:
            lb_rate = float(os.getenv("ACTMON_COST_LOAD_BALANCER_MONTH", "18"))
            return lb_rate, "network_lb_rate"
        if "nat" in name:
            nat_rate = float(os.getenv("ACTMON_COST_NAT_GATEWAY_MONTH", "12"))
            return nat_rate, "network_nat_rate"
        if "public ip" in name:
            ip_rate = float(os.getenv("ACTMON_COST_PUBLIC_IP_MONTH", "3"))
            return ip_rate, "network_public_ip_rate"
        net_default = float(os.getenv("ACTMON_COST_NETWORK_DEFAULT_MONTH", "5"))
        return net_default, "network_default_rate"
    if resource.resource_type == "database":
        db_default = float(os.getenv("ACTMON_COST_DATABASE_DEFAULT_MONTH", "350"))
        return db_default, "database_default_rate"

    shape = str(resource.shape_or_tier or "").lower()
    shape_rates = [
        ("vm.standard.e4.flex", float(os.getenv("ACTMON_COST_VM_E4_FLEX_MONTH", "70"))),
        ("vm.standard3.flex", float(os.getenv("ACTMON_COST_VM_STD3_FLEX_MONTH", "75"))),
        ("vm.standard", float(os.getenv("ACTMON_COST_VM_STANDARD_MONTH", "85"))),
        ("vm.denseio", float(os.getenv("ACTMON_COST_VM_DENSEIO_MONTH", "220"))),
        ("bm.standard", float(os.getenv("ACTMON_COST_BM_STANDARD_MONTH", "450"))),
        ("autonomous", float(os.getenv("ACTMON_COST_AUTONOMOUS_MONTH", "300"))),
    ]
    for key, rate in shape_rates:
        if key in shape:
            return rate, f"shape_rate_{key}"
    default_rate = float(os.getenv("ACTMON_COST_INSTANCE_DEFAULT_MONTH", "100"))
    return default_rate, "instance_default_rate"


def _fetch_oci_actual_cost_by_service(
    account,
    tenancy_ocid,
    days=30,
    start_utc=None,
    end_utc=None,
    group_by=None,
    filter_dimensions=None,
):
    try:
        import oci
    except Exception as ex:
        raise RuntimeError(f"OCI SDK not available: {ex}")

    config = _build_oci_config_from_account(account, tenancy_ocid=tenancy_ocid)
    required = ["user", "fingerprint", "tenancy", "region"]
    missing = [k for k in required if not config.get(k)]
    if missing:
        raise RuntimeError(f"Missing OCI credentials/settings: {', '.join(missing)}")
    if not (config.get("key_content") or config.get("key_file")):
        raise RuntimeError("Missing OCI private key: provide key content or key file path.")

    try:
        # Quick auth sanity check first to surface clearer root cause.
        identity = oci.identity.IdentityClient(config)
        identity.get_user(config["user"])
    except Exception as ex:
        raise RuntimeError(
            _format_oci_error(ex, f"OCI authentication check failed before usage API call | {_oci_auth_context(config, account=account)}")
        ) from ex
    models = oci.usage_api.models
    if start_utc is None or end_utc is None:
        end_utc = timezone.now().astimezone(dt_timezone.utc)
        start_utc = end_utc - timedelta(days=max(1, int(days)))
    else:
        start_utc = start_utc.astimezone(dt_timezone.utc)
        end_utc = end_utc.astimezone(dt_timezone.utc)

    # OCI Usage API requires UTC date-time precision with hh:mm:ss.mmm = 0.
    start_utc = start_utc.replace(hour=0, minute=0, second=0, microsecond=0)
    end_utc = end_utc.replace(hour=0, minute=0, second=0, microsecond=0)
    if end_utc <= start_utc:
        end_utc = start_utc + timedelta(days=1)

    requested_group_by = list(group_by or ["service", "region"])
    usage_filter = None
    if isinstance(filter_dimensions, dict) and filter_dimensions:
        dimensions = []
        for k, v in filter_dimensions.items():
            val = str(v or "").strip()
            key = str(k or "").strip()
            if key and val:
                dimensions.append(models.Dimension(key=key, value=val))
        if dimensions:
            usage_filter = models.Filter(operator="AND", dimensions=dimensions)

    details = models.RequestSummarizedUsagesDetails(
        tenant_id=tenancy_ocid,
        time_usage_started=start_utc,
        time_usage_ended=end_utc,
        # "TOTAL" is not accepted by OCI Usage API; fetch daily and aggregate.
        granularity="DAILY",
        query_type="COST",
        group_by=requested_group_by,
        filter=usage_filter,
        compartment_depth=6,
    )

    region_candidates = []
    # Try tenancy/account region first, then standard fallback endpoints for usage API.
    if config.get("region"):
        region_candidates.append(config.get("region"))
    env_usage_region = (os.getenv("ACTMON_OCI_USAGE_REGION") or "").strip()
    if env_usage_region:
        region_candidates.append(env_usage_region)
    for fallback in ["us-ashburn-1", "us-phoenix-1"]:
        if fallback not in region_candidates:
            region_candidates.append(fallback)

    response_items = None
    last_error = None
    errors_by_region = []
    used_region = None

    def _is_retryable_usage_error(ex):
        status = getattr(ex, "status", None)
        msg = str(getattr(ex, "message", ex) or "").lower()
        return (
            status in {408, 429, 500, 502, 503, 504}
            or "timed out" in msg
            or "bad gateway" in msg
            or "request endpoint" in msg
        )

    def _request_usage_items(client_obj, request_details, from_utc, to_utc):
        try:
            resp = client_obj.request_summarized_usages(request_details)
            return list(getattr(resp.data, "items", []) or [])
        except Exception as first_ex:
            # Large windows can timeout/transiently fail; fallback to day-wise chunks.
            if not _is_retryable_usage_error(first_ex):
                raise
            items = []
            cursor = from_utc
            while cursor < to_utc:
                next_cursor = min(cursor + timedelta(days=1), to_utc)
                chunk_details = models.RequestSummarizedUsagesDetails(
                    tenant_id=tenancy_ocid,
                    time_usage_started=cursor,
                    time_usage_ended=next_cursor,
                    granularity="DAILY",
                    query_type="COST",
                    group_by=requested_group_by,
                    filter=usage_filter,
                    compartment_depth=6,
                )
                chunk_resp = client_obj.request_summarized_usages(chunk_details)
                items.extend(list(getattr(chunk_resp.data, "items", []) or []))
                cursor = next_cursor
            return items

    for endpoint_region in region_candidates:
        try:
            config_for_usage = dict(config)
            config_for_usage["region"] = endpoint_region
            connect_timeout = float(os.getenv("ACTMON_OCI_USAGE_CONNECT_TIMEOUT_SEC", "10"))
            read_timeout = float(os.getenv("ACTMON_OCI_USAGE_READ_TIMEOUT_SEC", "120"))
            client = oci.usage_api.UsageapiClient(config_for_usage, timeout=(connect_timeout, read_timeout))
            response_items = _request_usage_items(client, details, start_utc, end_utc)
            used_region = endpoint_region
            break
        except Exception as ex:
            last_error = ex
            errors_by_region.append((endpoint_region, ex))
            continue
    if response_items is None:
        msg = str(last_error or "")
        # Prefer the configured-region error for root-cause clarity.
        primary_error = None
        for region_name, ex in errors_by_region:
            if region_name == config.get("region"):
                primary_error = ex
                break
        if primary_error is None:
            primary_error = last_error
        if primary_error is not None:
            pmsg = str(primary_error)
            if "NotAuthenticated" in pmsg or "status': 401" in pmsg or "status: 401" in pmsg:
                raise RuntimeError(
                    _format_oci_error(primary_error, f"OCI Usage API auth failed | {_oci_auth_context(config, account=account)}")
                ) from primary_error
            raise RuntimeError(
                f"OCI Usage API failed in primary region '{config.get('region') or '-'}': {primary_error}"
            ) from primary_error
        raise RuntimeError(f"Usage API call failed across regions {region_candidates}: {msg}") from last_error
    items = response_items

    rows = []
    total = 0.0
    currency = "USD"
    field_map = {
        "service": "service",
        "region": "region",
        "compartmentId": "compartment_id",
        "compartmentPath": "compartment_path",
        "compartmentName": "compartment_name",
        "resourceId": "resource_id",
        "tenantName": "tenant_name",
    }
    for it in items:
        amount = float(getattr(it, "computed_amount", 0) or 0)
        total += amount
        currency = getattr(it, "currency", None) or currency
        row = {"amount": amount, "currency": currency}
        for gb in requested_group_by:
            attr = field_map.get(gb)
            if attr:
                row[attr] = getattr(it, attr, None)
        # Common fields used by callers.
        row["service"] = row.get("service") or getattr(it, "service", None) or "Unknown Service"
        row["region"] = row.get("region") or getattr(it, "region", None) or "Unknown Region"
        row["compartment_path"] = row.get("compartment_path") or getattr(it, "compartment_path", None) or "-"
        row["resource_id"] = row.get("resource_id") or getattr(it, "resource_id", None) or "-"
        rows.append(row)
    rows.sort(key=lambda x: x["amount"], reverse=True)
    return {
        "rows": rows,
        "total": total,
        "currency": currency,
        "start": start_utc,
        "end": end_utc,
        "endpoint_region": used_region or (config.get("region") or "-"),
    }


def _resolve_cost_window(period_key):
    now = timezone.now()
    today = now.date()

    def day_start(d):
        return timezone.make_aware(datetime.combine(d, dt_time.min), timezone.get_current_timezone()).astimezone(dt_timezone.utc)

    if period_key == "this_week":
        week_start = today - timedelta(days=today.weekday())
        start = day_start(week_start)
        end = now.astimezone(dt_timezone.utc)
        label = "This Week"
    elif period_key == "this_month":
        month_start = today.replace(day=1)
        start = day_start(month_start)
        end = now.astimezone(dt_timezone.utc)
        label = "This Month"
    elif period_key == "last_month":
        this_month_start = today.replace(day=1)
        last_month_end = this_month_start - timedelta(days=1)
        last_month_start = last_month_end.replace(day=1)
        start = day_start(last_month_start)
        end = day_start(this_month_start)
        label = "Last Month"
    elif period_key == "this_year":
        year_start = today.replace(month=1, day=1)
        start = day_start(year_start)
        end = now.astimezone(dt_timezone.utc)
        label = "This Year"
    elif period_key == "last_7_days":
        start = (now - timedelta(days=7)).astimezone(dt_timezone.utc)
        end = now.astimezone(dt_timezone.utc)
        label = "Last 7 Days"
    else:
        # default last_30_days
        start = (now - timedelta(days=30)).astimezone(dt_timezone.utc)
        end = now.astimezone(dt_timezone.utc)
        label = "Last 30 Days"
        period_key = "last_30_days"

    period_days = max(1, int((end - start).total_seconds() / 86400))
    return {
        "key": period_key,
        "label": label,
        "start_utc": start,
        "end_utc": end,
        "days": period_days,
    }


def _actual_cost_type_for_service(provider, service_name):
    s = str(service_name or "").lower()
    p = str(provider or "").lower()
    if p == "aws":
        if any(k in s for k in ["ec2", "compute", "lambda", "eks", "ecs", "fargate", "elasticache"]):
            return "instance"
        if any(k in s for k in ["rds", "aurora", "dynamodb", "redshift", "documentdb", "neptune"]):
            return "database"
        if any(k in s for k in ["ebs", "efs", "fsx", "snapshot", "backup"]):
            return "storage"
        if any(k in s for k in ["s3", "glacier", "object storage"]):
            return "object_storage"
        if any(k in s for k in ["vpc", "nat gateway", "elb", "load balancer", "route 53", "cloudfront", "data transfer"]):
            return "networking"
        return "other"
    if p == "azure":
        if any(k in s for k in ["virtual machines", "vm", "container", "kubernetes", "app service", "functions"]):
            return "instance"
        if any(k in s for k in ["sql database", "azure sql", "postgresql", "mysql", "mariadb", "cosmos db"]):
            return "database"
        if any(k in s for k in ["disk", "managed disks", "files", "backup"]):
            return "storage"
        if any(k in s for k in ["storage", "blob", "archive"]):
            return "object_storage"
        if any(k in s for k in ["bandwidth", "virtual network", "load balancer", "application gateway", "public ip", "vpn gateway", "expressroute"]):
            return "networking"
        return "other"
    if p == "oracle":
        if any(k in s for k in ["compute", "vm", "bare metal", "container engine", "functions"]):
            return "instance"
        if any(k in s for k in ["database", "autonomous", "mysql", "exadata"]):
            return "database"
        if any(k in s for k in ["block volume", "file storage", "backup"]):
            return "storage"
        if any(k in s for k in ["object storage", "archive storage"]):
            return "object_storage"
        if any(k in s for k in ["load balancer", "nat gateway", "public ip", "fastconnect", "vcn", "data transfer"]):
            return "networking"
        return "other"
    return "other"


@login_required(login_url='login')
@role_required(["Admin", "Operator", "Viewer"])
def oracle_cloud_cost_dashboard(request):
    tenancy_id = (request.GET.get("tenancy_id") or "").strip()
    compartment_id = (request.GET.get("compartment_id") or "").strip()
    selected_region = (request.GET.get("region") or "").strip()
    selected_actual_service = (request.GET.get("actual_service") or "").strip()
    auto_sync = (request.GET.get("auto_sync") or "").strip() == "1"
    # Default to OCI real cost (Usage API). Allow explicit opt-out with actual_cost=0.
    actual_cost_requested = (request.GET.get("actual_cost") or "1").strip() != "0"
    actual_cost_applied = False
    period_key = (request.GET.get("cost_period") or "last_30_days").strip()
    table_type = (request.GET.get("table_type") or "all").strip().lower()
    table_state = (request.GET.get("table_state") or "all").strip().lower()
    table_cost = (request.GET.get("table_cost") or "all").strip().lower()
    cost_window = _resolve_cost_window(period_key)
    cost_days = cost_window["days"]

    account_id = (request.GET.get("account_id") or "").strip()
    accessible_ids = _accessible_cloud_account_ids_for_user(request.user, provider="Oracle")
    if account_id.isdigit() and int(account_id) not in accessible_ids:
        return HttpResponseForbidden("Insufficient permissions")
    sync_messages = []
    sync_errors = []
    if auto_sync:
        auto_sync_result = _run_cloud_auto_discovery_scoped(
            "Oracle",
            _oracle_auto_discover,
            accessible_account_ids=accessible_ids,
            force=True,
            account_id=(int(account_id) if account_id.isdigit() else None),
        )
        if auto_sync_result["ran"] > 0:
            sync_messages.append(f"Auto-discovery completed for {auto_sync_result['ran']} Oracle account(s).")
        sync_errors = list(auto_sync_result["errors"])

    resources_qs = OracleResource.objects.select_related(
        "compartment", "compartment__tenancy", "compartment__tenancy__cloud_account"
    ).filter(compartment__tenancy__cloud_account_id__in=accessible_ids)
    if tenancy_id.isdigit():
        resources_qs = resources_qs.filter(compartment__tenancy_id=int(tenancy_id))
    if compartment_id.isdigit():
        resources_qs = resources_qs.filter(compartment_id=int(compartment_id))

    def _resource_region(resource_obj):
        meta = resource_obj.metadata if isinstance(resource_obj.metadata, dict) else {}
        region_name = (
            str(meta.get("region") or "").strip()
            or str(meta.get("region_name") or "").strip()
            or str(getattr(resource_obj.compartment.tenancy.cloud_account, "region", "") or "").strip()
        )
        return region_name or "Unknown Region"

    selected_region_key = selected_region.lower()
    valid_type_filters = {"all", "instance", "storage", "database", "networking", "object_storage", "other"}
    valid_state_filters = {"all", "running", "stopped"}
    valid_cost_filters = {"all", "zero", "non_zero"}
    if table_type not in valid_type_filters:
        table_type = "all"
    if table_state not in valid_state_filters:
        table_state = "all"
    if table_cost not in valid_cost_filters:
        table_cost = "all"

    def _is_stopped(resource_obj):
        return str(resource_obj.lifecycle_state or "").upper() in {"STOPPED", "STOPPING", "INACTIVE", "TERMINATED"}

    def _matches_table_filter(row_obj):
        r_obj = row_obj["resource"]
        if table_type != "all" and r_obj.resource_type != table_type:
            return False
        if table_state == "running" and _is_stopped(r_obj):
            return False
        if table_state == "stopped" and not _is_stopped(r_obj):
            return False
        row_cost = float(row_obj.get("monthly_cost") or 0.0)
        if table_cost == "zero" and row_cost > 0:
            return False
        if table_cost == "non_zero" and row_cost <= 0:
            return False
        return True

    resource_rows = []
    total_monthly = 0.0
    total_instance = 0.0
    total_storage = 0.0
    total_database = 0.0
    total_networking = 0.0
    total_object_storage = 0.0
    total_other = 0.0
    by_tenancy = defaultdict(float)
    by_compartment = defaultdict(float)
    by_type = defaultdict(float)
    by_region = defaultdict(float)
    stopped_instance_count = 0
    stopped_instance_monthly = 0.0

    for r in resources_qs:
        cost, source = _estimate_oracle_resource_cost_monthly(r)
        cost = float(max(cost, 0.0))
        region_name = _resource_region(r)
        by_region[region_name] += cost
        if selected_region_key and region_name.lower() != selected_region_key:
            continue
        total_monthly += cost
        by_tenancy[(r.compartment.tenancy_id, r.compartment.tenancy.tenancy_name)] += cost
        by_compartment[(r.compartment_id, f"{r.compartment.tenancy.tenancy_name} / {r.compartment.compartment_name}")] += cost
        by_type[r.resource_type] += cost
        if r.resource_type == "instance":
            total_instance += cost
            if str(r.lifecycle_state or "").upper() in {"STOPPED", "STOPPING", "INACTIVE"}:
                stopped_instance_count += 1
                stopped_instance_monthly += cost
        elif r.resource_type == "storage":
            total_storage += cost
        elif r.resource_type == "database":
            total_database += cost
        elif r.resource_type == "networking":
            total_networking += cost
        elif r.resource_type == "object_storage":
            total_object_storage += cost
        else:
            total_other += cost
        resource_rows.append({
            "resource": r,
            "region": region_name,
            "monthly_cost": cost,
            "cost_source": source,
        })

    resource_rows.sort(key=lambda x: x["monthly_cost"], reverse=True)
    filtered_resource_rows = [r for r in resource_rows if _matches_table_filter(r)]
    filtered_resource_rows.sort(key=lambda x: x["monthly_cost"], reverse=True)
    top_resources = filtered_resource_rows[:20]
    top_tenancies = sorted(
        [{"id": k[0], "name": k[1], "monthly_cost": v} for k, v in by_tenancy.items()],
        key=lambda x: x["monthly_cost"],
        reverse=True
    )[:12]
    top_compartments = sorted(
        [{"id": k[0], "name": k[1], "monthly_cost": v} for k, v in by_compartment.items()],
        key=lambda x: x["monthly_cost"],
        reverse=True
    )[:20]
    selected_tenancy_id = int(tenancy_id) if tenancy_id.isdigit() else None
    selected_compartment_id = int(compartment_id) if compartment_id.isdigit() else None
    annual_run_rate = total_monthly * 12.0
    period_factor = float(cost_days) / 30.0
    period_total = total_monthly * period_factor
    period_instance = total_instance * period_factor
    period_storage = total_storage * period_factor
    period_database = total_database * period_factor
    period_networking = total_networking * period_factor
    period_object_storage = total_object_storage * period_factor
    period_other = total_other * period_factor
    for t in top_tenancies:
        t["period_cost"] = float(t["monthly_cost"]) * period_factor
    for c in top_compartments:
        c["period_cost"] = float(c["monthly_cost"]) * period_factor
    selected_compartment_resource_rows = []
    selected_compartment_type_rows = []
    selected_compartment_total_monthly = 0.0
    selected_compartment_total_period = 0.0
    if selected_compartment_id:
        selected_compartment_resource_rows = [
            r for r in resource_rows
            if int(getattr(r.get("resource"), "compartment_id", 0) or 0) == int(selected_compartment_id)
        ]
        selected_compartment_resource_rows.sort(key=lambda x: float(x.get("monthly_cost") or 0.0), reverse=True)
        type_bucket = defaultdict(float)
        for row in selected_compartment_resource_rows:
            rtype = str(row["resource"].resource_type or "other")
            type_bucket[rtype] += float(row.get("monthly_cost") or 0.0)
            selected_compartment_total_monthly += float(row.get("monthly_cost") or 0.0)
        selected_compartment_total_period = selected_compartment_total_monthly * period_factor
        selected_compartment_type_rows = [
            {"name": k, "monthly_cost": v, "period_cost": v * period_factor}
            for k, v in sorted(type_bucket.items(), key=lambda kv: kv[1], reverse=True)
        ]
    top_regions = sorted(
        [{"name": k, "monthly_cost": v, "period_cost": v * period_factor} for k, v in by_region.items()],
        key=lambda x: x["monthly_cost"],
        reverse=True
    )
    if total_monthly > 0:
        top3 = sum(x["monthly_cost"] for x in resource_rows[:3])
        top3_share = (top3 / total_monthly) * 100.0
    else:
        top3_share = 0.0

    stopped_no_cost_rows = [
        r for r in resource_rows
        if r["resource"].resource_type == "instance" and _is_stopped(r["resource"]) and float(r.get("monthly_cost") or 0.0) <= 0.0
    ]
    stopped_billed_rows = [
        r for r in resource_rows
        if r["resource"].resource_type == "instance" and _is_stopped(r["resource"]) and float(r.get("monthly_cost") or 0.0) > 0.0
    ]
    running_zero_cost_rows = [
        r for r in resource_rows
        if r["resource"].resource_type == "instance" and not _is_stopped(r["resource"]) and float(r.get("monthly_cost") or 0.0) <= 0.0
    ]

    savings_ideas = []
    if stopped_instance_count > 0:
        savings_ideas.append(
            f"{stopped_instance_count} stopped instance(s) still estimated at ${stopped_instance_monthly:,.2f}/month."
        )
    if top3_share >= 40:
        savings_ideas.append(
            f"Top 3 resources contribute {top3_share:.1f}% of monthly spend. Focus optimization there first."
        )
    if total_storage > 0 and total_storage / max(total_monthly, 1) >= 0.35:
        savings_ideas.append("Storage cost share is high. Review unattached/oversized volumes and retention.")
    if not savings_ideas:
        savings_ideas.append("No obvious outlier detected. Track month-over-month trend after each rightsizing cycle.")
    if stopped_no_cost_rows:
        savings_ideas.append(
            f"{len(stopped_no_cost_rows)} stopped instance(s) currently estimated at $0.00/month."
        )
    if running_zero_cost_rows:
        savings_ideas.append(
            f"{len(running_zero_cost_rows)} running instance(s) estimated at $0.00/month. Verify pricing metadata for accuracy."
        )

    tenancies = OracleTenancy.objects.filter(cloud_account_id__in=accessible_ids).order_by("tenancy_name")
    compartments = OracleCompartment.objects.order_by("compartment_name")
    selected_tenancy = OracleTenancy.objects.filter(id=selected_tenancy_id, cloud_account_id__in=accessible_ids).first() if selected_tenancy_id else None
    selected_compartment = OracleCompartment.objects.filter(id=selected_compartment_id).first() if selected_compartment_id else None
    if selected_tenancy_id:
        compartments = compartments.filter(tenancy_id=selected_tenancy_id)

    actual_cost_rows = []
    actual_cost_total = None
    actual_cost_currency = "USD"
    actual_cost_window = ""
    actual_cost_errors = []
    actual_tenancy_rows = []
    actual_region_rows = []
    actual_service_resource_rows = []
    if actual_cost_requested:
        tenancy_targets = OracleTenancy.objects.none()
        if selected_tenancy_id:
            tenancy_targets = OracleTenancy.objects.filter(id=selected_tenancy_id, cloud_account_id__in=accessible_ids).select_related("cloud_account")
        else:
            tenancy_targets = OracleTenancy.objects.filter(cloud_account_id__in=accessible_ids).select_related("cloud_account")
        tenancy_targets = list(tenancy_targets)
        if not tenancy_targets:
            actual_cost_errors.append("No Oracle tenancy found for this scope. Showing estimated inventory model.")
        merged_by_service = defaultdict(float)
        merged_by_region = defaultdict(float)
        merged_by_tenancy = defaultdict(float)
        window_start = None
        window_end = None
        endpoint_region_used = "-"
        successful_tenancies = 0
        for t in tenancy_targets:
            try:
                result = _fetch_oci_actual_cost_by_service(
                    t.cloud_account,
                    t.tenancy_ocid,
                    days=cost_days,
                    start_utc=cost_window["start_utc"],
                    end_utc=cost_window["end_utc"],
                )
                for row in result["rows"]:
                    row_region = str(row.get("region") or "Unknown Region")
                    if selected_region_key and row_region.lower() != selected_region_key:
                        continue
                    key = f"{row['service']}|{row_region}"
                    amount = float(row["amount"] or 0)
                    merged_by_service[key] += amount
                    merged_by_region[row_region] += amount
                    merged_by_tenancy[(t.id, t.tenancy_name)] += amount
                actual_cost_currency = result.get("currency") or actual_cost_currency
                window_start = result.get("start")
                window_end = result.get("end")
                endpoint_region_used = result.get("endpoint_region") or endpoint_region_used
                successful_tenancies += 1
            except Exception as ex:
                actual_cost_errors.append(f"{t.tenancy_name}: {ex}")
        actual_cost_applied = successful_tenancies > 0
        actual_cost_rows = sorted(
            [
                {
                    "service": k.split("|", 1)[0],
                    "region": k.split("|", 1)[1] if "|" in k else "Unknown Region",
                    "amount": v,
                    "currency": actual_cost_currency,
                }
                for k, v in merged_by_service.items()
            ],
            key=lambda x: x["amount"],
            reverse=True
        )
        actual_cost_total = sum(r["amount"] for r in actual_cost_rows) if actual_cost_applied else None
        tenancy_cost_map = {k[0]: float(v) for k, v in merged_by_tenancy.items()}
        actual_tenancy_rows = []
        for t in tenancies:
            period_cost_val = tenancy_cost_map.get(int(t.id), 0.0)
            actual_tenancy_rows.append(
                {
                    "id": int(t.id),
                    "name": t.tenancy_name,
                    "period_cost": period_cost_val,
                    "monthly_cost": (period_cost_val / max(float(cost_days), 1.0)) * 30.0,
                }
            )
        actual_tenancy_rows.sort(key=lambda x: (x["period_cost"], x["name"]), reverse=True)
        actual_region_rows = sorted(
            [
                {
                    "name": region_name,
                    "period_cost": value,
                    "monthly_cost": (value / max(float(cost_days), 1.0)) * 30.0,
                }
                for region_name, value in merged_by_region.items()
            ],
            key=lambda x: x["period_cost"],
            reverse=True,
        )
        if actual_cost_applied and window_start and window_end:
            actual_cost_window = (
                f"{local_label(window_start, '%Y-%m-%d')} to {local_label(window_end, '%Y-%m-%d')} "
                f"(all usage regions, endpoint used: {endpoint_region_used})"
            )

        if actual_cost_applied:
            actual_by_type = defaultdict(float)
            for row in actual_cost_rows:
                actual_by_type[_actual_cost_type_for_service("oracle", row.get("service"))] += float(row.get("amount") or 0.0)
            period_total = float(actual_cost_total or 0.0)
            period_instance = float(actual_by_type.get("instance") or 0.0)
            period_storage = float(actual_by_type.get("storage") or 0.0)
            period_database = float(actual_by_type.get("database") or 0.0)
            period_networking = float(actual_by_type.get("networking") or 0.0)
            period_object_storage = float(actual_by_type.get("object_storage") or 0.0)
            period_other = float(actual_by_type.get("other") or 0.0)
            total_monthly = (period_total / max(float(cost_days), 1.0)) * 30.0
            annual_run_rate = total_monthly * 12.0
            top_tenancies = actual_tenancy_rows[:12]
            top_regions = actual_region_rows
            by_type = defaultdict(float, actual_by_type)
        elif not actual_cost_errors:
            actual_cost_errors.append("OCI real cost API returned no successful tenancy response. Showing estimated inventory model.")

        if actual_cost_applied and selected_tenancy_id and selected_region and selected_actual_service:
            merged_by_resource = defaultdict(float)
            tenancy_resource_qs = OracleResource.objects.select_related("compartment", "compartment__tenancy")
            if selected_tenancy_id:
                tenancy_resource_qs = tenancy_resource_qs.filter(compartment__tenancy_id=selected_tenancy_id)
            tenancy_resource_map = {str(r.resource_ocid or ""): r for r in tenancy_resource_qs}
            for t in tenancy_targets:
                try:
                    rresult = _fetch_oci_actual_cost_by_service(
                        t.cloud_account,
                        t.tenancy_ocid,
                        days=cost_days,
                        start_utc=cost_window["start_utc"],
                        end_utc=cost_window["end_utc"],
                        group_by=["service", "resourceId", "region"],
                        filter_dimensions={"region": selected_region},
                    )
                    for row in rresult["rows"]:
                        rgn = str(row.get("region") or "").strip().lower()
                        if rgn and rgn != selected_region_key:
                            continue
                        svc = str(row.get("service") or "Unknown Service")
                        if svc.lower() != selected_actual_service.lower():
                            continue
                        rid = str(row.get("resource_id") or "-")
                        merged_by_resource[(rid, svc)] += float(row.get("amount") or 0.0)
                except Exception as ex:
                    actual_cost_errors.append(f"{t.tenancy_name} service drilldown: {ex}")

            for (rid, svc), value in sorted(merged_by_resource.items(), key=lambda kv: kv[1], reverse=True):
                mapped = tenancy_resource_map.get(rid)
                actual_service_resource_rows.append(
                    {
                        "resource_id": rid,
                        "resource_name": (mapped.resource_name if mapped else rid),
                        "resource_type": (mapped.resource_type if mapped else _actual_cost_type_for_service("oracle", svc)),
                        "state": (mapped.lifecycle_state if mapped else "-"),
                        "service": svc,
                        "period_cost": value,
                        "monthly_cost": (value / max(float(cost_days), 1.0)) * 30.0,
                    }
                )

    # AI-style forecasting and optimization heuristics for Oracle scope
    category_rows = sorted(
        [{"name": k, "monthly_cost": v} for k, v in by_type.items()],
        key=lambda x: x["monthly_cost"],
        reverse=True
    )
    base_period_cost = period_total
    if actual_cost_applied and actual_cost_total is not None:
        base_period_cost = float(actual_cost_total)
    daily_cost = base_period_cost / max(float(cost_days), 1.0)
    normalized_monthly_cost = daily_cost * 30.0
    top_category_share = 0.0
    if category_rows and total_monthly > 0:
        top_category_share = float(category_rows[0]["monthly_cost"] / max(total_monthly, 1e-9))
    storage_share = (total_storage / max(total_monthly, 1e-9)) if total_monthly > 0 else 0.0
    db_share = (total_database / max(total_monthly, 1e-9)) if total_monthly > 0 else 0.0
    risk_growth_pct = min(
        16.0,
        max(
            2.0,
            (top_category_share * 8.0)
            + (2.0 if len(stopped_billed_rows) > 0 else 0.0)
            + (1.5 if storage_share > 0.35 else 0.0)
            + (1.0 if db_share > 0.35 else 0.0),
        ),
    )
    monthly_growth = risk_growth_pct / 100.0
    forecast_rows = []
    running = normalized_monthly_cost
    for i in range(1, 7):
        running = running * (1.0 + monthly_growth)
        forecast_rows.append({"label": f"M+{i}", "projected_cost": running, "growth_pct": risk_growth_pct})
    forecast_annual = sum(r["projected_cost"] for r in forecast_rows[:6]) + (forecast_rows[-1]["projected_cost"] * 6 if forecast_rows else 0.0)

    stopped_billed_monthly = sum(float(r.get("monthly_cost") or 0.0) for r in stopped_billed_rows)
    top3_monthly = sum(float(x.get("monthly_cost") or 0.0) for x in filtered_resource_rows[:3])
    potential_savings_monthly = 0.0
    ai_recommendations = []
    if stopped_billed_monthly > 0:
        save = stopped_billed_monthly * 0.70
        potential_savings_monthly += save
        ai_recommendations.append({
            "severity": "High",
            "area": "Stopped But Billed",
            "insight": f"{len(stopped_billed_rows)} stopped instance(s) still incur ~${stopped_billed_monthly:,.2f}/month.",
            "action": "Stop/delete idle compute, clean public endpoints, validate backup/volume residual costs.",
            "saving_estimate": save,
        })
    if storage_share > 0.35:
        save = total_storage * 0.18
        potential_savings_monthly += save
        ai_recommendations.append({
            "severity": "Medium",
            "area": "Storage Heavy Mix",
            "insight": f"Storage is {storage_share * 100:.1f}% of monthly cost.",
            "action": "Archive cold data, tune retention, and remove unattached volumes.",
            "saving_estimate": save,
        })
    if top_category_share > 0.55:
        save = top3_monthly * 0.12
        potential_savings_monthly += save
        top_name = category_rows[0]["name"] if category_rows else "Top category"
        ai_recommendations.append({
            "severity": "Medium",
            "area": "Cost Concentration",
            "insight": f"{top_name} dominates at {top_category_share * 100:.1f}% of monthly scope cost.",
            "action": "Right-size top resources and enforce off-peak scheduling for non-critical workloads.",
            "saving_estimate": save,
        })
    if db_share > 0.35:
        save = total_database * 0.10
        potential_savings_monthly += save
        ai_recommendations.append({
            "severity": "Medium",
            "area": "Database Spend",
            "insight": f"Database contributes {db_share * 100:.1f}% of monthly scope cost.",
            "action": "Review DB shape/tier and consider autoscaling or lower non-prod shapes.",
            "saving_estimate": save,
        })
    if not ai_recommendations:
        ai_recommendations.append({
            "severity": "Info",
            "area": "Stable Cost Profile",
            "insight": "No strong cost outlier in selected scope.",
            "action": "Monitor weekly trend and tune top 5 resources by month-over-month growth.",
            "saving_estimate": 0.0,
        })

    def _rec_resource_hint(area_name):
        if area_name == "Stopped But Billed":
            src = stopped_billed_rows
        elif area_name == "Storage Heavy Mix":
            src = [x for x in filtered_resource_rows if x["resource"].resource_type == "storage"]
        elif area_name in {"Service Concentration", "Cost Concentration"}:
            src = filtered_resource_rows
        elif area_name == "Database Spend":
            src = [x for x in filtered_resource_rows if x["resource"].resource_type == "database"]
        else:
            src = filtered_resource_rows
        top_names = [x["resource"].resource_name for x in sorted(src, key=lambda y: float(y.get("monthly_cost") or 0), reverse=True)[:3]]
        if not top_names:
            return "No specific resource identified"
        if len(src) > len(top_names):
            return f"{', '.join(top_names)} (+{len(src) - len(top_names)} more)"
        return ", ".join(top_names)

    for rec in ai_recommendations:
        rec["affected_resources"] = _rec_resource_hint(rec.get("area"))

    ai_targets = []
    for row in filtered_resource_rows[:8]:
        monthly = float(row.get("monthly_cost") or 0.0)
        if monthly <= 0:
            continue
        r = row["resource"]
        hint = "Review rightsizing"
        if r.resource_type == "instance":
            hint = "Check shape/CPU sizing and schedule downtime for non-prod"
        elif r.resource_type == "storage":
            hint = "Review volume tiers and retention"
        elif r.resource_type == "database":
            hint = "Tune DB tier and instance shape"
        ai_targets.append({
            "resource_name": r.resource_name,
            "service": r.resource_type,
            "resource_group": r.compartment.compartment_name,
            "region": row.get("region") or "-",
            "monthly_cost": monthly,
            "optimization_hint": hint,
            "possible_reduction_pct": 8 if r.resource_type in {"instance", "database"} else 12,
        })

    context = {
        "total_monthly": total_monthly,
        "period_total": period_total,
        "period_instance": period_instance,
        "period_storage": period_storage,
        "period_database": period_database,
        "period_networking": period_networking,
        "period_object_storage": period_object_storage,
        "period_other": period_other,
        "ai_base_period_cost": base_period_cost,
        "ai_daily_cost": daily_cost,
        "ai_normalized_monthly": normalized_monthly_cost,
        "ai_risk_growth_pct": risk_growth_pct,
        "ai_forecast_rows": forecast_rows,
        "ai_forecast_annual": forecast_annual,
        "ai_recommendations": ai_recommendations,
        "ai_targets": ai_targets,
        "ai_potential_savings_monthly": potential_savings_monthly,
        "total_instance": total_instance,
        "total_storage": total_storage,
        "total_database": total_database,
        "total_networking": total_networking,
        "total_object_storage": total_object_storage,
        "total_other": total_other,
        "annual_run_rate": annual_run_rate,
        "resource_count": len(resource_rows),
        "filtered_resource_count": len(filtered_resource_rows),
        "top_resources": top_resources,
        "resource_rows_full": filtered_resource_rows[:500],
        "stopped_no_cost_rows": stopped_no_cost_rows[:200],
        "stopped_billed_rows": stopped_billed_rows[:200],
        "running_zero_cost_rows": running_zero_cost_rows[:200],
        "top_tenancies": top_tenancies,
        "top_compartments": top_compartments,
        "selected_compartment_resource_rows": selected_compartment_resource_rows[:300],
        "selected_compartment_type_rows": selected_compartment_type_rows,
        "selected_compartment_total_monthly": selected_compartment_total_monthly,
        "selected_compartment_total_period": selected_compartment_total_period,
        "top_regions": top_regions,
        "by_type": [{"name": k, "monthly_cost": v} for k, v in sorted(by_type.items())],
        "savings_ideas": savings_ideas,
        "selected_tenancy_id": selected_tenancy_id,
        "selected_compartment_id": selected_compartment_id,
        "selected_tenancy": selected_tenancy,
        "selected_compartment": selected_compartment,
        "selected_region": selected_region,
        "region_options": [x["name"] for x in top_regions],
        "table_type": table_type,
        "table_state": table_state,
        "table_cost": table_cost,
        "tenancies": tenancies,
        "compartments": compartments,
        "no_discovery_data": len(resource_rows) == 0,
        "sync_messages": sync_messages,
        "sync_errors": sync_errors,
        "actual_cost_requested": actual_cost_requested,
        "actual_cost_applied": actual_cost_applied,
        "actual_cost": actual_cost_applied,
        "cost_days": cost_days,
        "cost_period_key": cost_window["key"],
        "cost_period_label": cost_window["label"],
        "actual_cost_rows": actual_cost_rows,
        "actual_cost_total": actual_cost_total,
        "actual_cost_currency": actual_cost_currency,
        "actual_cost_window": actual_cost_window,
        "actual_cost_errors": actual_cost_errors,
        "actual_tenancy_rows": actual_tenancy_rows,
        "actual_region_rows": actual_region_rows,
        "actual_service_resource_rows": actual_service_resource_rows,
        "selected_actual_service": selected_actual_service,
        "cost_basis_label": (
            "Actual OCI Cost Management"
            if actual_cost_applied
            else ("Estimated Inventory Model (Actual OCI unavailable)" if actual_cost_requested else "Estimated Inventory Model")
        ),
    }
    return render(request, "oracle_cloud_cost.html", context)


def _build_aws_session_from_account(account):
    try:
        import boto3
    except Exception as ex:
        raise RuntimeError(f"boto3 not available: {ex}")
    access_key = (account.aws_access_key_id or "").strip()
    secret_key = (account.aws_secret_access_key or "").strip()
    session_token = (account.aws_session_token or "").strip()
    if not access_key or not secret_key:
        raise RuntimeError("Missing AWS credentials: Access Key ID and Secret Access Key are required.")
    region_name = (account.region or "us-east-1").strip() or "us-east-1"
    return boto3.Session(
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
        aws_session_token=session_token or None,
        region_name=region_name,
    )


def _aws_auto_discover(account):
    if account.provider != "AWS":
        raise RuntimeError("AWS discovery can run only for AWS provider accounts.")
    session = _build_aws_session_from_account(account)
    sts = session.client("sts", region_name=account.region or "us-east-1")
    caller = sts.get_caller_identity()
    aws_account_id = str(caller.get("Account") or "")
    if aws_account_id:
        account.aws_account_id = aws_account_id
        account.save(update_fields=["aws_account_id", "updated_at"])

    ec2_home = session.client("ec2", region_name=account.region or "us-east-1")
    regions = []
    try:
        for r in ec2_home.describe_regions(AllRegions=False).get("Regions", []):
            rn = str(r.get("RegionName") or "").strip()
            if rn:
                regions.append(rn)
    except Exception:
        if account.region:
            regions = [account.region]
    if not regions:
        regions = [account.region or "us-east-1"]

    AwsResource.objects.filter(cloud_account=account).delete()
    counters = {
        "regions": len(regions),
        "instances": 0,
        "storage": 0,
        "database": 0,
        "networking": 0,
        "object_storage": 0,
        "other": 0,
    }

    for region in regions:
        # EC2 Instances
        try:
            ec2 = session.client("ec2", region_name=region)
            paginator = ec2.get_paginator("describe_instances")
            for page in paginator.paginate():
                for reservation in page.get("Reservations", []):
                    for inst in reservation.get("Instances", []):
                        state = ((inst.get("State") or {}).get("Name") or "running").upper()
                        inst_id = str(inst.get("InstanceId") or "")
                        name_tag = ""
                        for tag in inst.get("Tags", []) or []:
                            if tag.get("Key") == "Name":
                                name_tag = str(tag.get("Value") or "")
                                break
                        AwsResource.objects.create(
                            cloud_account=account,
                            region=region,
                            service_name="EC2",
                            resource_type="instance",
                            resource_name=name_tag or inst_id,
                            resource_id=inst_id,
                            lifecycle_state=state,
                            shape_or_tier=str(inst.get("InstanceType") or ""),
                            size_gb=0,
                            metadata={
                                "platform": inst.get("Platform") or "linux",
                                "tags": inst.get("Tags") or [],
                            },
                        )
                        counters["instances"] += 1
        except Exception:
            pass

        # EBS Volumes
        try:
            ec2 = session.client("ec2", region_name=region)
            paginator = ec2.get_paginator("describe_volumes")
            for page in paginator.paginate():
                for vol in page.get("Volumes", []):
                    vol_id = str(vol.get("VolumeId") or "")
                    size_gb = float(vol.get("Size") or 0)
                    vtype = str(vol.get("VolumeType") or "")
                    state = str(vol.get("State") or "available").upper()
                    AwsResource.objects.create(
                        cloud_account=account,
                        region=region,
                        service_name="EBS",
                        resource_type="storage",
                        resource_name=vol_id,
                        resource_id=vol_id,
                        lifecycle_state=state,
                        shape_or_tier=vtype,
                        size_gb=size_gb,
                        metadata={
                            "iops": vol.get("Iops"),
                            "throughput": vol.get("Throughput"),
                            "tags": vol.get("Tags") or [],
                        },
                    )
                    counters["storage"] += 1
        except Exception:
            pass

        # RDS
        try:
            rds = session.client("rds", region_name=region)
            marker = None
            while True:
                kwargs = {"Marker": marker} if marker else {}
                resp = rds.describe_db_instances(**kwargs)
                for db in resp.get("DBInstances", []):
                    db_id = str(db.get("DBInstanceIdentifier") or "")
                    storage_gb = float(db.get("AllocatedStorage") or 0)
                    status = str(db.get("DBInstanceStatus") or "available").upper()
                    AwsResource.objects.create(
                        cloud_account=account,
                        region=region,
                        service_name="RDS",
                        resource_type="database",
                        resource_name=db_id,
                        resource_id=str(db.get("DbiResourceId") or db_id),
                        lifecycle_state=status,
                        shape_or_tier=str(db.get("DBInstanceClass") or ""),
                        size_gb=storage_gb,
                        metadata={
                            "engine": db.get("Engine"),
                            "multi_az": db.get("MultiAZ"),
                            "tags": db.get("TagList") or [],
                        },
                    )
                    counters["database"] += 1
                marker = resp.get("Marker")
                if not marker:
                    break
        except Exception:
            pass

        # Load Balancers + NAT + Elastic IP
        try:
            elb2 = session.client("elbv2", region_name=region)
            marker = None
            while True:
                kwargs = {"Marker": marker} if marker else {}
                resp = elb2.describe_load_balancers(**kwargs)
                for lb in resp.get("LoadBalancers", []):
                    arn = str(lb.get("LoadBalancerArn") or "")
                    name = str(lb.get("LoadBalancerName") or arn)
                    state = str(((lb.get("State") or {}).get("Code") or "active")).upper()
                    lb_type = str(lb.get("Type") or "")
                    AwsResource.objects.create(
                        cloud_account=account,
                        region=region,
                        service_name="ELB",
                        resource_type="networking",
                        resource_name=name,
                        resource_id=arn,
                        lifecycle_state=state,
                        shape_or_tier=lb_type,
                        size_gb=0,
                        metadata={},
                    )
                    counters["networking"] += 1
                marker = resp.get("NextMarker")
                if not marker:
                    break
        except Exception:
            pass

        try:
            ec2 = session.client("ec2", region_name=region)
            for nat in ec2.describe_nat_gateways().get("NatGateways", []):
                nat_id = str(nat.get("NatGatewayId") or "")
                AwsResource.objects.create(
                    cloud_account=account,
                    region=region,
                    service_name="NAT Gateway",
                    resource_type="networking",
                    resource_name=nat_id,
                    resource_id=nat_id,
                    lifecycle_state=str(nat.get("State") or "available").upper(),
                    shape_or_tier="nat_gateway",
                    size_gb=0,
                    metadata={},
                )
                counters["networking"] += 1
            for addr in ec2.describe_addresses().get("Addresses", []):
                alloc = str(addr.get("AllocationId") or addr.get("PublicIp") or "")
                AwsResource.objects.create(
                    cloud_account=account,
                    region=region,
                    service_name="Elastic IP",
                    resource_type="networking",
                    resource_name=alloc,
                    resource_id=alloc,
                    lifecycle_state="ALLOCATED",
                    shape_or_tier="public_ip",
                    size_gb=0,
                    metadata={},
                )
                counters["networking"] += 1
        except Exception:
            pass

    # S3 is global; add bucket entries with Unknown size unless metrics are ingested.
    try:
        s3 = session.client("s3", region_name=account.region or "us-east-1")
        for b in s3.list_buckets().get("Buckets", []):
            bname = str(b.get("Name") or "")
            if not bname:
                continue
            bucket_region = "us-east-1"
            try:
                loc = s3.get_bucket_location(Bucket=bname).get("LocationConstraint")
                bucket_region = loc or "us-east-1"
            except Exception:
                pass
            AwsResource.objects.create(
                cloud_account=account,
                region=bucket_region,
                service_name="S3",
                resource_type="object_storage",
                resource_name=bname,
                resource_id=bname,
                lifecycle_state="ACTIVE",
                shape_or_tier="standard",
                size_gb=0,
                metadata={"note": "size unknown from API-only discovery"},
            )
            counters["object_storage"] += 1
    except Exception:
        pass

    counters["total"] = AwsResource.objects.filter(cloud_account=account).count()
    counters["aws_account_id"] = aws_account_id
    return counters


def _estimate_aws_resource_cost_monthly(resource):
    meta = resource.metadata or {}
    override = meta.get("estimated_monthly_usd")
    if override is not None:
        try:
            return float(override), "metadata_override"
        except Exception:
            pass
    if resource.resource_type == "storage":
        rate = float(os.getenv("ACTMON_AWS_STORAGE_GB_MONTH", "0.08"))
        return max(float(resource.size_gb or 0), 0.0) * rate, f"storage_rate_{rate}/gb"
    if resource.resource_type == "object_storage":
        rate = float(os.getenv("ACTMON_AWS_OBJECT_STORAGE_GB_MONTH", "0.023"))
        return max(float(resource.size_gb or 0), 0.0) * rate, f"object_storage_rate_{rate}/gb"
    if resource.resource_type == "database":
        # RDS estimate = instance class baseline + allocated storage (+ Multi-AZ factor).
        cls = str(resource.shape_or_tier or "").lower()
        engine = str((meta.get("engine") or "")).lower()
        multi_az = bool(meta.get("multi_az"))
        storage_gb = max(float(resource.size_gb or 0), 0.0)

        class_rates = [
            ("db.t3.micro", float(os.getenv("ACTMON_AWS_RDS_T3_MICRO_MONTH", "14"))),
            ("db.t3.small", float(os.getenv("ACTMON_AWS_RDS_T3_SMALL_MONTH", "28"))),
            ("db.t3.medium", float(os.getenv("ACTMON_AWS_RDS_T3_MEDIUM_MONTH", "56"))),
            ("db.m5.large", float(os.getenv("ACTMON_AWS_RDS_M5_LARGE_MONTH", "140"))),
            ("db.r5.large", float(os.getenv("ACTMON_AWS_RDS_R5_LARGE_MONTH", "175"))),
            ("db.r6g.large", float(os.getenv("ACTMON_AWS_RDS_R6G_LARGE_MONTH", "165"))),
        ]
        class_monthly = float(os.getenv("ACTMON_AWS_DATABASE_DEFAULT_MONTH", "120"))
        for key, val in class_rates:
            if key in cls:
                class_monthly = val
                break
        # Aurora tends to be priced differently; keep conservative default override.
        if "aurora" in engine:
            class_monthly = max(class_monthly, float(os.getenv("ACTMON_AWS_AURORA_DEFAULT_MONTH", "160")))

        storage_rate = float(os.getenv("ACTMON_AWS_RDS_STORAGE_GB_MONTH", "0.115"))
        storage_monthly = storage_gb * storage_rate
        maz_factor = float(os.getenv("ACTMON_AWS_RDS_MULTI_AZ_FACTOR", "2.0")) if multi_az else 1.0
        total = (class_monthly * maz_factor) + storage_monthly
        return total, f"rds_estimate(class={class_monthly},storage={storage_rate}/gb,multi_az={multi_az})"
    if resource.resource_type == "networking":
        tier = str(resource.shape_or_tier or "").lower()
        name = str(resource.resource_name or "").lower()
        if "nat" in tier or "nat" in name:
            return float(os.getenv("ACTMON_AWS_NAT_GATEWAY_MONTH", "32")), "nat_gateway_rate"
        if "public_ip" in tier or "eip" in name or "ip" in tier:
            return float(os.getenv("ACTMON_AWS_PUBLIC_IP_MONTH", "3")), "public_ip_rate"
        if "application" in tier or "network" in tier or "gateway" in tier:
            return float(os.getenv("ACTMON_AWS_LB_MONTH", "22")), "load_balancer_rate"
        return float(os.getenv("ACTMON_AWS_NETWORK_DEFAULT_MONTH", "8")), "network_default_rate"

    # instance
    itype = str(resource.shape_or_tier or "").lower()
    hours_per_month = float(os.getenv("ACTMON_AWS_HOURS_PER_MONTH", "730"))
    hourly_rates = {
        "t3.nano": float(os.getenv("ACTMON_AWS_EC2_T3_NANO_HOURLY", "0.0052")),
        "t3.micro": float(os.getenv("ACTMON_AWS_EC2_T3_MICRO_HOURLY", "0.0104")),
        "t3.small": float(os.getenv("ACTMON_AWS_EC2_T3_SMALL_HOURLY", "0.0208")),
        "t3.medium": float(os.getenv("ACTMON_AWS_EC2_T3_MEDIUM_HOURLY", "0.0416")),
        "t3a.nano": float(os.getenv("ACTMON_AWS_EC2_T3A_NANO_HOURLY", "0.0047")),
        "t3a.micro": float(os.getenv("ACTMON_AWS_EC2_T3A_MICRO_HOURLY", "0.0094")),
        "t3a.small": float(os.getenv("ACTMON_AWS_EC2_T3A_SMALL_HOURLY", "0.0188")),
        "t3a.medium": float(os.getenv("ACTMON_AWS_EC2_T3A_MEDIUM_HOURLY", "0.0376")),
        "m5.large": float(os.getenv("ACTMON_AWS_EC2_M5_LARGE_HOURLY", "0.096")),
        "c5.large": float(os.getenv("ACTMON_AWS_EC2_C5_LARGE_HOURLY", "0.085")),
        "r5.large": float(os.getenv("ACTMON_AWS_EC2_R5_LARGE_HOURLY", "0.126")),
    }
    for key, hr in hourly_rates.items():
        if key in itype:
            return hr * hours_per_month, f"instance_hourly_{key}@{hr}/h"
    return float(os.getenv("ACTMON_AWS_INSTANCE_DEFAULT_MONTH", "55")), "instance_default_rate"


def _fetch_aws_actual_cost_by_service(account, start_utc, end_utc):
    session = _build_aws_session_from_account(account)
    try:
        ce = session.client("ce", region_name="us-east-1")
    except Exception as ex:
        raise RuntimeError(f"AWS Cost Explorer client failed: {ex}")

    try:
        start_str = start_utc.date().isoformat()
        end_str = end_utc.date().isoformat()
        resp = ce.get_cost_and_usage(
            TimePeriod={"Start": start_str, "End": end_str},
            Granularity="MONTHLY",
            Metrics=["UnblendedCost"],
            GroupBy=[{"Type": "DIMENSION", "Key": "SERVICE"}, {"Type": "DIMENSION", "Key": "REGION"}],
        )
    except Exception as ex:
        raise RuntimeError(f"AWS Cost Explorer query failed: {ex}")

    merged = defaultdict(float)
    currency = "USD"
    for r in resp.get("ResultsByTime", []):
        for g in r.get("Groups", []):
            keys = g.get("Keys", [])
            service = str(keys[0] if len(keys) > 0 else "Unknown Service")
            region = str(keys[1] if len(keys) > 1 else "Unknown Region")
            amount = float(((g.get("Metrics") or {}).get("UnblendedCost") or {}).get("Amount") or 0.0)
            unit = ((g.get("Metrics") or {}).get("UnblendedCost") or {}).get("Unit")
            if unit:
                currency = unit
            merged[(service, region)] += amount
    rows = [
        {"service": s, "region": r, "amount": amt, "currency": currency}
        for (s, r), amt in merged.items()
    ]
    rows.sort(key=lambda x: x["amount"], reverse=True)
    return {"rows": rows, "currency": currency, "total": sum(x["amount"] for x in rows), "start": start_utc, "end": end_utc}


def _fetch_aws_actual_cost_by_resource(account, start_utc, end_utc, region_filter=None):
    """
    Returns actual billed costs grouped by SERVICE + RESOURCE_ID.
    Note: Requires Cost Explorer resource-level data enabled in AWS billing settings.
    """
    session = _build_aws_session_from_account(account)
    try:
        ce = session.client("ce", region_name="us-east-1")
    except Exception as ex:
        raise RuntimeError(f"AWS Cost Explorer client failed: {ex}")

    start_str = start_utc.date().isoformat()
    end_str = end_utc.date().isoformat()
    params = {
        "TimePeriod": {"Start": start_str, "End": end_str},
        "Granularity": "MONTHLY",
        "Metrics": ["UnblendedCost"],
        "GroupBy": [
            {"Type": "DIMENSION", "Key": "SERVICE"},
            {"Type": "DIMENSION", "Key": "RESOURCE_ID"},
        ],
    }
    if region_filter:
        params["Filter"] = {"Dimensions": {"Key": "REGION", "Values": [region_filter]}}

    try:
        resp = ce.get_cost_and_usage(**params)
    except Exception as ex:
        raise RuntimeError(
            "AWS resource-level cost query failed. "
            "Enable Cost Explorer resource-level data (RESOURCE_ID) in billing settings."
        ) from ex

    rows = []
    currency = "USD"
    for r in resp.get("ResultsByTime", []):
        for g in r.get("Groups", []):
            keys = g.get("Keys", [])
            service = str(keys[0] if len(keys) > 0 else "Unknown Service")
            resource_id = str(keys[1] if len(keys) > 1 else "").strip()
            amount = float(((g.get("Metrics") or {}).get("UnblendedCost") or {}).get("Amount") or 0.0)
            unit = ((g.get("Metrics") or {}).get("UnblendedCost") or {}).get("Unit")
            if unit:
                currency = unit
            rows.append({
                "service": service,
                "resource_id": resource_id,
                "amount": amount,
                "currency": currency,
            })
    rows.sort(key=lambda x: x["amount"], reverse=True)
    return {"rows": rows, "currency": currency, "total": sum(x["amount"] for x in rows), "start": start_utc, "end": end_utc}


@login_required(login_url='login')
@role_required(["Admin", "Operator", "Viewer"])
def aws_cloud_register(request):
    message = ""
    error = ""
    accessible_ids = _accessible_cloud_account_ids_for_user(request.user, provider="AWS")
    if request.method == "POST":
        action = (request.POST.get("action") or "").strip()
        manage_actions = {"register_account", "update_account_credentials", "delete_account"}
        discovery_actions = {"sync_account"}
        if action in manage_actions:
            deny = _deny_if_missing_permission(request, PERM_CLOUD_ACCOUNT_MANAGE)
            if deny is not None:
                return deny
        elif action in discovery_actions:
            deny = _deny_if_missing_permission(request, PERM_CLOUD_DISCOVERY)
            if deny is not None:
                return deny
        try:
            if action == "register_account":
                account_name = (request.POST.get("account_name") or "").strip()
                region = (request.POST.get("region") or "us-east-1").strip()
                environment = (request.POST.get("environment") or "Development").strip()
                auth_mode = (request.POST.get("auth_mode") or "Access Key").strip()
                aws_access_key_id = (request.POST.get("aws_access_key_id") or "").strip()
                aws_secret_access_key = (request.POST.get("aws_secret_access_key") or "").strip()
                aws_session_token = (request.POST.get("aws_session_token") or "").strip()
                auto_discover = (request.POST.get("auto_discover_aws") or "1") == "1"
                notes = (request.POST.get("notes") or "").strip()
                if not account_name:
                    raise ValueError("Account Name is required.")
                if not aws_access_key_id or not aws_secret_access_key:
                    raise ValueError("AWS Access Key ID and Secret Access Key are required.")
                acc = CloudAccount.objects.create(
                    provider="AWS",
                    account_name=account_name,
                    region=region,
                    environment=environment if environment in {"Production", "UAT", "Development"} else "Development",
                    auth_mode=auth_mode,
                    aws_access_key_id=aws_access_key_id,
                    aws_secret_access_key=aws_secret_access_key,
                    aws_session_token=aws_session_token,
                    auto_discovery_enabled=auto_discover,
                    notes=notes,
                    is_active=True,
                )
                message = "AWS account registered."
                if auto_discover:
                    d = _aws_auto_discover(acc)
                    message += (
                        f" Discovery done: account={d.get('aws_account_id') or '-'}, regions={d['regions']}, "
                        f"instances={d['instances']}, storage={d['storage']}, databases={d['database']}, "
                        f"networking={d['networking']}, object_storage={d['object_storage']}."
                    )
            elif action == "sync_account":
                cloud_account_id = int(request.POST.get("cloud_account_id") or 0)
                if not cloud_account_id:
                    raise ValueError("Cloud account is required for sync.")
                if cloud_account_id not in accessible_ids:
                    raise ValueError("Cloud account is outside your scope.")
                acc = CloudAccount.objects.get(id=cloud_account_id, provider="AWS")
                d = _aws_auto_discover(acc)
                message = (
                    f"Discovery completed for {acc.account_name}: account={d.get('aws_account_id') or '-'}, regions={d['regions']}, "
                    f"instances={d['instances']}, storage={d['storage']}, databases={d['database']}, networking={d['networking']}, object_storage={d['object_storage']}."
                )
            elif action == "update_account_credentials":
                cloud_account_id = int(request.POST.get("cloud_account_id") or 0)
                if not cloud_account_id:
                    raise ValueError("Cloud account is required.")
                if cloud_account_id not in accessible_ids:
                    raise ValueError("Cloud account is outside your scope.")
                acc = CloudAccount.objects.get(id=cloud_account_id, provider="AWS")
                acc.account_name = (request.POST.get("account_name") or acc.account_name).strip() or acc.account_name
                acc.region = (request.POST.get("region") or acc.region or "us-east-1").strip()
                acc.environment = (request.POST.get("environment") or acc.environment).strip()
                if acc.environment not in {"Production", "UAT", "Development"}:
                    acc.environment = "Development"
                acc.auth_mode = (request.POST.get("auth_mode") or "Access Key").strip() or "Access Key"
                acc.aws_access_key_id = (request.POST.get("aws_access_key_id") or "").strip()
                acc.aws_secret_access_key = (request.POST.get("aws_secret_access_key") or "").strip()
                acc.aws_session_token = (request.POST.get("aws_session_token") or "").strip()
                acc.notes = (request.POST.get("notes") or "").strip()
                acc.is_active = (request.POST.get("is_active") or "1") == "1"
                acc.auto_discovery_enabled = (request.POST.get("auto_discover_aws") or "1") == "1"
                acc.save()
                message = f"Updated AWS credentials for account '{acc.account_name}'."
                if (request.POST.get("auto_discover_aws") or "1") == "1":
                    d = _aws_auto_discover(acc)
                    message += (
                        f" Discovery done: account={d.get('aws_account_id') or '-'}, regions={d['regions']}, "
                        f"instances={d['instances']}, storage={d['storage']}, databases={d['database']}, "
                        f"networking={d['networking']}, object_storage={d['object_storage']}."
                    )
            elif action == "delete_account":
                cloud_account_id = int(request.POST.get("cloud_account_id") or 0)
                confirm_text = (request.POST.get("confirm_text") or "").strip().upper()
                if not cloud_account_id:
                    raise ValueError("Cloud account is required.")
                if confirm_text != "DELETE":
                    raise ValueError("Type DELETE to confirm account deletion.")
                if cloud_account_id not in accessible_ids:
                    raise ValueError("Cloud account is outside your scope.")
                acc = CloudAccount.objects.get(id=cloud_account_id, provider="AWS")
                resources_count = AwsResource.objects.filter(cloud_account=acc).count()
                account_name = acc.account_name
                acc.delete()
                message = f"Deleted AWS account '{account_name}' and linked resources={resources_count}."
        except Exception as ex:
            error = str(ex)

    accounts = CloudAccount.objects.filter(provider="AWS", id__in=accessible_ids).order_by("account_name")
    context = {"message": message, "error": error, "accounts": accounts}
    return render(request, "aws_cloud_register.html", context)


@login_required(login_url='login')
@role_required(["Admin", "Operator", "Viewer"])
def aws_cloud_inventory(request):
    account_id = (request.GET.get("account_id") or "").strip()
    auto_sync = (request.GET.get("auto_sync") or "").strip() == "1"
    accessible_ids = _accessible_cloud_account_ids_for_user(request.user, provider="AWS")
    account_id_int = int(account_id) if account_id.isdigit() else None
    if account_id_int and account_id_int not in accessible_ids:
        return HttpResponseForbidden("Insufficient permissions")
    sync_messages = []
    sync_errors = []
    auto_sync_result = _run_cloud_auto_discovery_scoped(
        "AWS",
        _aws_auto_discover,
        accessible_account_ids=accessible_ids,
        force=auto_sync,
        account_id=account_id_int,
    )
    if auto_sync and auto_sync_result["ran"] > 0:
        sync_messages.append(f"Auto-discovery completed for {auto_sync_result['ran']} AWS account(s).")
    sync_errors.extend(auto_sync_result["errors"])

    accounts = CloudAccount.objects.filter(provider="AWS", id__in=accessible_ids).order_by("account_name")
    resources = AwsResource.objects.select_related("cloud_account").filter(cloud_account_id__in=accessible_ids).order_by("cloud_account__account_name", "region", "resource_type", "resource_name")
    context = {
        "accounts": accounts,
        "resources": resources,
        "counts": {
            "accounts": accounts.count(),
            "regions": AwsResource.objects.filter(cloud_account_id__in=accessible_ids).values("region").distinct().count(),
            "instances": AwsResource.objects.filter(cloud_account_id__in=accessible_ids, resource_type="instance").count(),
            "storage": AwsResource.objects.filter(cloud_account_id__in=accessible_ids, resource_type="storage").count(),
            "databases": AwsResource.objects.filter(cloud_account_id__in=accessible_ids, resource_type="database").count(),
            "networking": AwsResource.objects.filter(cloud_account_id__in=accessible_ids, resource_type="networking").count(),
            "object_storage": AwsResource.objects.filter(cloud_account_id__in=accessible_ids, resource_type="object_storage").count(),
            "other": AwsResource.objects.filter(cloud_account_id__in=accessible_ids, resource_type="other").count(),
        },
        "sync_messages": sync_messages,
        "sync_errors": sync_errors,
    }
    return render(request, "aws_cloud_inventory.html", context)


@login_required(login_url='login')
@role_required(["Admin", "Operator", "Viewer"])
def aws_cloud_cost_dashboard(request):
    account_id = (request.GET.get("account_id") or "").strip()
    selected_region = (request.GET.get("region") or "").strip()
    selected_group = (request.GET.get("group") or "").strip()
    selected_service = (request.GET.get("service") or "").strip()
    auto_sync = (request.GET.get("auto_sync") or "").strip() == "1"
    accessible_ids = _accessible_cloud_account_ids_for_user(request.user, provider="AWS")
    account_id_int = int(account_id) if account_id.isdigit() else None
    if account_id_int and account_id_int not in accessible_ids:
        return HttpResponseForbidden("Insufficient permissions")
    actual_cost = (request.GET.get("actual_cost") or "").strip() == "1"
    period_key = (request.GET.get("cost_period") or "last_30_days").strip()
    cost_window = _resolve_cost_window(period_key)
    period_factor = float(cost_window["days"]) / 30.0

    table_type = (request.GET.get("table_type") or "all").strip().lower()
    table_state = (request.GET.get("table_state") or "all").strip().lower()
    table_cost = (request.GET.get("table_cost") or "all").strip().lower()
    valid_type_filters = {"all", "instance", "storage", "database", "networking", "object_storage", "other"}
    valid_state_filters = {"all", "running", "stopped"}
    valid_cost_filters = {"all", "zero", "non_zero"}
    if table_type not in valid_type_filters:
        table_type = "all"
    if table_state not in valid_state_filters:
        table_state = "all"
    if table_cost not in valid_cost_filters:
        table_cost = "all"

    sync_messages = []
    sync_errors = []
    if auto_sync:
        auto_sync_result = _run_cloud_auto_discovery_scoped(
            "AWS",
            _aws_auto_discover,
            accessible_account_ids=accessible_ids,
            force=True,
            account_id=account_id_int,
        )
        if auto_sync_result["ran"] > 0:
            sync_messages.append(f"Auto-discovery completed for {auto_sync_result['ran']} AWS account(s).")
        sync_errors = list(auto_sync_result["errors"])

    resources_qs = AwsResource.objects.select_related("cloud_account").filter(cloud_account_id__in=accessible_ids)
    if account_id_int:
        resources_qs = resources_qs.filter(cloud_account_id=account_id_int)
    if selected_region:
        resources_qs = resources_qs.filter(region__iexact=selected_region)

    def _is_stopped(state_text):
        s = str(state_text or "").upper()
        return s in {"STOPPED", "STOPPING", "INACTIVE", "TERMINATED", "STOPPING"}

    rows = []
    by_account = defaultdict(float)
    by_region = defaultdict(float)
    by_type = defaultdict(float)
    by_service = defaultdict(float)
    by_group = defaultdict(float)
    total_monthly = total_instance = total_storage = total_database = total_networking = total_object_storage = total_other = 0.0

    def _group_label_for_resource(resource_obj):
        meta = resource_obj.metadata if isinstance(resource_obj.metadata, dict) else {}
        tags = meta.get("tags")
        candidate = ""
        if isinstance(tags, dict):
            for key in ("Name", "name", "App", "app", "Application", "application", "Project", "project", "Environment", "environment"):
                val = str(tags.get(key) or "").strip()
                if val:
                    candidate = f"{key}:{val}"
                    break
        elif isinstance(tags, list):
            for item in tags:
                if not isinstance(item, dict):
                    continue
                k = str(item.get("Key") or item.get("key") or "").strip()
                v = str(item.get("Value") or item.get("value") or "").strip()
                if k and v:
                    candidate = f"{k}:{v}"
                    break
        if candidate:
            return candidate
        # Fallback to service bucket when explicit tags are not available.
        svc = str(resource_obj.service_name or "").strip()
        return svc if svc else "Untagged / Unclassified"

    for r in resources_qs:
        cost, source = _estimate_aws_resource_cost_monthly(r)
        cost = float(max(cost, 0.0))
        total_monthly += cost
        by_account[(r.cloud_account_id, r.cloud_account.account_name)] += cost
        by_region[r.region or "Unknown Region"] += cost
        by_group[_group_label_for_resource(r)] += cost
        by_type[r.resource_type] += cost
        by_service[r.service_name or "Unknown Service"] += cost
        if r.resource_type == "instance":
            total_instance += cost
        elif r.resource_type == "storage":
            total_storage += cost
        elif r.resource_type == "database":
            total_database += cost
        elif r.resource_type == "networking":
            total_networking += cost
        elif r.resource_type == "object_storage":
            total_object_storage += cost
        else:
            total_other += cost
        rows.append({
            "resource": r,
            "monthly_cost": cost,
            "cost_source": source,
            "group_label": _group_label_for_resource(r),
        })

    def _matches(row_obj):
        res = row_obj["resource"]
        if table_type != "all" and res.resource_type != table_type:
            return False
        if table_state == "running" and _is_stopped(res.lifecycle_state):
            return False
        if table_state == "stopped" and not _is_stopped(res.lifecycle_state):
            return False
        c = float(row_obj.get("monthly_cost") or 0.0)
        if table_cost == "zero" and c > 0:
            return False
        if table_cost == "non_zero" and c <= 0:
            return False
        return True

    rows.sort(key=lambda x: x["monthly_cost"], reverse=True)
    filtered_rows = [x for x in rows if _matches(x)]
    filtered_rows.sort(key=lambda x: x["monthly_cost"], reverse=True)

    top_accounts = sorted(
        [{"id": k[0], "name": k[1], "monthly_cost": v, "period_cost": v * period_factor} for k, v in by_account.items()],
        key=lambda x: x["monthly_cost"], reverse=True
    )
    top_regions = sorted(
        [{"name": k, "monthly_cost": v, "period_cost": v * period_factor} for k, v in by_region.items()],
        key=lambda x: x["monthly_cost"], reverse=True
    )
    by_service_rows = sorted(
        [{"name": k, "monthly_cost": v, "period_cost": v * period_factor} for k, v in by_service.items()],
        key=lambda x: x["monthly_cost"], reverse=True
    )
    by_group_rows = sorted(
        [{"name": k, "monthly_cost": v, "period_cost": v * period_factor} for k, v in by_group.items()],
        key=lambda x: x["monthly_cost"], reverse=True
    )

    group_scope_rows = [r for r in rows if not selected_group or str(r.get("group_label") or "").lower() == selected_group.lower()]
    service_scope_source = group_scope_rows if selected_group else rows
    service_scope_rows = [r for r in service_scope_source if not selected_service or str(r["resource"].service_name or "").lower() == selected_service.lower()]
    group_service_map = defaultdict(float)
    for row in service_scope_source:
        sname = str(row["resource"].service_name or "Unknown Service")
        group_service_map[sname] += float(row.get("monthly_cost") or 0.0)
    group_service_rows = sorted(
        [{"name": k, "monthly_cost": v, "period_cost": v * period_factor} for k, v in group_service_map.items()],
        key=lambda x: x["monthly_cost"], reverse=True
    )
    selected_group_total_monthly = sum(float(r.get("monthly_cost") or 0.0) for r in group_scope_rows)
    selected_group_total_period = selected_group_total_monthly * period_factor

    stopped_no_cost_rows = [r for r in rows if r["resource"].resource_type == "instance" and _is_stopped(r["resource"].lifecycle_state) and r["monthly_cost"] <= 0]
    stopped_billed_rows = [r for r in rows if r["resource"].resource_type == "instance" and _is_stopped(r["resource"].lifecycle_state) and r["monthly_cost"] > 0]
    period_total = total_monthly * period_factor
    period_instance = total_instance * period_factor
    period_storage = total_storage * period_factor
    period_database = total_database * period_factor
    period_networking = total_networking * period_factor
    period_object_storage = total_object_storage * period_factor
    period_other = total_other * period_factor
    annual_run_rate = total_monthly * 12.0

    actual_cost_rows = []
    actual_cost_total = None
    actual_cost_currency = "USD"
    actual_cost_errors = []
    actual_cost_window = ""
    actual_component_rows = []
    actual_component_errors = []
    if actual_cost:
        targets = CloudAccount.objects.filter(provider="AWS", id__in=accessible_ids)
        if account_id_int:
            targets = targets.filter(id=account_id_int)
        merged = defaultdict(float)
        merged_component = defaultdict(float)
        for acc in targets:
            try:
                result = _fetch_aws_actual_cost_by_service(acc, cost_window["start_utc"], cost_window["end_utc"])
                for row in result["rows"]:
                    rgn = str(row.get("region") or "Unknown Region")
                    if selected_region and rgn.lower() != selected_region.lower():
                        continue
                    merged[(row["service"], rgn)] += float(row["amount"] or 0)
                actual_cost_currency = result.get("currency") or actual_cost_currency
            except Exception as ex:
                actual_cost_errors.append(f"{acc.account_name}: {ex}")
            try:
                cres = _fetch_aws_actual_cost_by_resource(
                    acc,
                    cost_window["start_utc"],
                    cost_window["end_utc"],
                    region_filter=(selected_region or None),
                )
                for row in cres["rows"]:
                    rid = str(row.get("resource_id") or "").strip()
                    if not rid:
                        continue
                    svc = str(row.get("service") or "Unknown Service")
                    merged_component[(svc, rid)] += float(row.get("amount") or 0.0)
            except Exception as ex:
                actual_component_errors.append(f"{acc.account_name}: {ex}")
        actual_cost_rows = sorted(
            [{"service": k[0], "region": k[1], "amount": v, "currency": actual_cost_currency} for k, v in merged.items()],
            key=lambda x: x["amount"], reverse=True
        )
        actual_component_rows = sorted(
            [{"service": k[0], "resource_id": k[1], "amount": v, "currency": actual_cost_currency} for k, v in merged_component.items()],
            key=lambda x: x["amount"], reverse=True
        )
        actual_cost_total = sum(x["amount"] for x in actual_cost_rows)
        actual_cost_window = f"{local_label(cost_window['start_utc'], '%Y-%m-%d')} to {local_label(cost_window['end_utc'], '%Y-%m-%d')}"

        # Map actual AWS service names into dashboard categories for more accurate period breakdown.
        actual_by_type = defaultdict(float)
        for row in actual_cost_rows:
            actual_by_type[_actual_cost_type_for_service("aws", row.get("service"))] += float(row.get("amount") or 0.0)

        # Override period totals using actual billing when requested.
        period_total = float(actual_cost_total or 0.0)
        period_instance = float(actual_by_type.get("instance") or 0.0)
        period_storage = float(actual_by_type.get("storage") or 0.0)
        period_database = float(actual_by_type.get("database") or 0.0)
        period_networking = float(actual_by_type.get("networking") or 0.0)
        period_object_storage = float(actual_by_type.get("object_storage") or 0.0)
        period_other = float(actual_by_type.get("other") or 0.0)
        # Derive monthly/annual run-rate from actual selected period.
        total_monthly = (period_total / max(float(cost_window["days"]), 1.0)) * 30.0
        annual_run_rate = total_monthly * 12.0

    # AI-style forecasting and optimization heuristics for AWS scope
    base_period_cost = total_monthly * period_factor
    if actual_cost_total is not None and actual_cost_total > 0:
        base_period_cost = float(actual_cost_total)
    daily_cost = base_period_cost / max(float(cost_window["days"]), 1.0)
    normalized_monthly_cost = daily_cost * 30.0
    top_service_share = 0.0
    if by_service_rows and total_monthly > 0:
        top_service_share = float(by_service_rows[0]["monthly_cost"] / max(total_monthly, 1e-9))
    storage_share = (total_storage / max(total_monthly, 1e-9)) if total_monthly > 0 else 0.0
    db_share = (total_database / max(total_monthly, 1e-9)) if total_monthly > 0 else 0.0
    risk_growth_pct = min(
        18.0,
        max(
            2.0,
            (top_service_share * 9.0)
            + (2.0 if len(stopped_billed_rows) > 0 else 0.0)
            + (1.5 if storage_share > 0.35 else 0.0)
            + (1.0 if db_share > 0.35 else 0.0),
        ),
    )
    monthly_growth = risk_growth_pct / 100.0
    forecast_rows = []
    running = normalized_monthly_cost
    for i in range(1, 7):
        running = running * (1.0 + monthly_growth)
        forecast_rows.append({"label": f"M+{i}", "projected_cost": running, "growth_pct": risk_growth_pct})
    forecast_annual = sum(r["projected_cost"] for r in forecast_rows[:6]) + (forecast_rows[-1]["projected_cost"] * 6 if forecast_rows else 0.0)

    stopped_billed_monthly = sum(float(r.get("monthly_cost") or 0.0) for r in stopped_billed_rows)
    top3_monthly = sum(float(x.get("monthly_cost") or 0.0) for x in filtered_rows[:3])
    potential_savings_monthly = 0.0
    ai_recommendations = []
    if stopped_billed_monthly > 0:
        save = stopped_billed_monthly * 0.70
        potential_savings_monthly += save
        ai_recommendations.append({
            "severity": "High",
            "area": "Stopped But Billed",
            "insight": f"{len(stopped_billed_rows)} stopped instance(s) still incur ~${stopped_billed_monthly:,.2f}/month.",
            "action": "Delete idle compute dependencies (EBS, EIP, snapshots) and cleanup unused reservations.",
            "saving_estimate": save,
        })
    if storage_share > 0.35:
        save = total_storage * 0.18
        potential_savings_monthly += save
        ai_recommendations.append({
            "severity": "Medium",
            "area": "Storage Heavy Mix",
            "insight": f"Storage is {storage_share * 100:.1f}% of monthly cost.",
            "action": "Apply lifecycle rules, move cold data to infrequent/archival tiers, and delete unattached volumes.",
            "saving_estimate": save,
        })
    if top_service_share > 0.55:
        save = top3_monthly * 0.12
        potential_savings_monthly += save
        top_service_name = by_service_rows[0]["name"] if by_service_rows else "Top service"
        ai_recommendations.append({
            "severity": "Medium",
            "area": "Service Concentration",
            "insight": f"{top_service_name} dominates at {top_service_share * 100:.1f}% of monthly scope cost.",
            "action": "Right-size top resources and schedule non-critical workloads to reduce runtime hours.",
            "saving_estimate": save,
        })
    if db_share > 0.35:
        save = total_database * 0.10
        potential_savings_monthly += save
        ai_recommendations.append({
            "severity": "Medium",
            "area": "Database Spend",
            "insight": f"Database contributes {db_share * 100:.1f}% of monthly scope cost.",
            "action": "Tune DB classes/storage/autoscaling and review backup retention policy.",
            "saving_estimate": save,
        })
    if not ai_recommendations:
        ai_recommendations.append({
            "severity": "Info",
            "area": "Stable Cost Profile",
            "insight": "No strong cost outlier in selected scope.",
            "action": "Track forecast vs actual weekly and tune top 5 resources by trend.",
            "saving_estimate": 0.0,
        })

    ai_targets = []
    for row in filtered_rows[:8]:
        monthly = float(row.get("monthly_cost") or 0.0)
        if monthly <= 0:
            continue
        r = row["resource"]
        hint = "Review rightsizing"
        if r.resource_type == "instance":
            hint = "Check instance family/size, schedule, and savings plan fit"
        elif r.resource_type == "storage":
            hint = "Tune storage tier/lifecycle and cleanup unattached volumes"
        elif r.resource_type == "database":
            hint = "Tune DB class/storage/autoscaling"
        ai_targets.append({
            "resource_name": r.resource_name,
            "service": r.service_name or "-",
            "resource_group": r.cloud_account.account_name,
            "region": r.region or "-",
            "monthly_cost": monthly,
            "optimization_hint": hint,
            "possible_reduction_pct": 8 if r.resource_type in {"instance", "database"} else 12,
        })

    selected_account_id = account_id_int
    selected_account = CloudAccount.objects.filter(id=selected_account_id, provider="AWS", id__in=accessible_ids).first() if selected_account_id else None
    accounts = CloudAccount.objects.filter(provider="AWS", id__in=accessible_ids).order_by("account_name")
    context = {
        "accounts": accounts,
        "selected_account_id": selected_account_id,
        "selected_account": selected_account,
        "selected_region": selected_region,
        "selected_group": selected_group,
        "selected_service": selected_service,
        "cost_period_key": cost_window["key"],
        "cost_period_label": cost_window["label"],
        "cost_days": cost_window["days"],
        "table_type": table_type,
        "table_state": table_state,
        "table_cost": table_cost,
        "top_accounts": top_accounts,
        "top_regions": top_regions,
        "by_service_rows": by_service_rows,
        "by_group_rows": by_group_rows,
        "group_service_rows": group_service_rows,
        "selected_group_total_monthly": selected_group_total_monthly,
        "selected_group_total_period": selected_group_total_period,
        "group_scope_rows": group_scope_rows[:500],
        "service_scope_rows": service_scope_rows[:500],
        "by_type": [{"name": k, "monthly_cost": v} for k, v in sorted(by_type.items())],
        "total_monthly": total_monthly,
        "annual_run_rate": annual_run_rate,
        "period_total": period_total,
        "period_instance": period_instance,
        "period_storage": period_storage,
        "period_database": period_database,
        "period_networking": period_networking,
        "period_object_storage": period_object_storage,
        "period_other": period_other,
        "ai_base_period_cost": base_period_cost,
        "ai_daily_cost": daily_cost,
        "ai_normalized_monthly": normalized_monthly_cost,
        "ai_risk_growth_pct": risk_growth_pct,
        "ai_forecast_rows": forecast_rows,
        "ai_forecast_annual": forecast_annual,
        "ai_recommendations": ai_recommendations,
        "ai_targets": ai_targets,
        "ai_potential_savings_monthly": potential_savings_monthly,
        "resource_rows_full": filtered_rows[:500],
        "top_resources": filtered_rows[:20],
        "resource_count": len(rows),
        "filtered_resource_count": len(filtered_rows),
        "stopped_no_cost_rows": stopped_no_cost_rows[:200],
        "stopped_billed_rows": stopped_billed_rows[:200],
        "sync_messages": sync_messages,
        "sync_errors": sync_errors,
        "actual_cost": actual_cost,
        "actual_cost_rows": actual_cost_rows,
        "actual_cost_total": actual_cost_total,
        "actual_cost_currency": actual_cost_currency,
        "actual_cost_window": actual_cost_window,
        "actual_cost_errors": actual_cost_errors,
        "actual_component_rows": actual_component_rows[:300],
        "actual_component_errors": actual_component_errors,
        "no_discovery_data": len(rows) == 0,
    }
    return render(request, "aws_cloud_cost.html", context)


@login_required(login_url='login')
@role_required(["Admin", "Operator", "Viewer"])
def sqlserver_dashboard(request):
    hours = int(request.GET.get('hours', 24))
    start_time, end_time = get_time_range(hours)

    accessible_names = _accessible_agent_names_for_user(request.user)
    agents_qs = Agent.objects.filter(db_type="SQLServer", agent_name__in=accessible_names).order_by('agent_name')
    metrics = AgentMetric.objects.filter(
        agent_name__in=agents_qs.values_list('agent_name', flat=True),
        timestamp__range=[start_time, end_time]
    ).order_by('-timestamp')

    latest_by_agent = {}
    for m in metrics:
        if m.agent_name not in latest_by_agent:
            latest_by_agent[m.agent_name] = m

    snap_map = {}
    snaps = SqlServerDbSnapshot.objects.filter(
        agent_name__in=agents_qs.values_list('agent_name', flat=True),
        timestamp__range=[start_time, end_time]
    ).order_by('-timestamp')
    for s in snaps:
        if s.agent_name not in snap_map:
            snap_map[s.agent_name] = s

    now = timezone.now()
    rows = []
    health_counts = {"healthy": 0, "warning": 0, "critical": 0}
    online_count = 0
    offline_count = 0
    for agent in agents_qs:
        hb = agent.last_heartbeat
        is_online = bool(hb and (now - hb).total_seconds() <= 120)
        if is_online:
            online_count += 1
        else:
            offline_count += 1
        latest = latest_by_agent.get(agent.agent_name)
        snap = snap_map.get(agent.agent_name)
        status = "Offline"
        if is_online:
            status = "Online"
        offline_seconds = int((now - hb).total_seconds()) if (hb and not is_online) else 0
        health = "healthy"
        if latest:
            health, _ = get_health_status(latest.db_cpu, latest.host_cpu, latest.host_memory, latest.active_sessions)
        health_counts[health] += 1
        rows.append({
            "agent_name": agent.agent_name,
            "hostname": agent.hostname,
            "ip_address": agent.ip_address,
            "environment": agent.environment,
            "status": status,
            "is_online": is_online,
            "last_heartbeat": hb,
            "offline_duration": format_seconds(offline_seconds) if offline_seconds else "-",
            "db_cpu": float(getattr(latest, "db_cpu", 0) or 0),
            "host_cpu": float(getattr(latest, "host_cpu", 0) or 0),
            "sessions": int(getattr(latest, "active_sessions", 0) or 0),
            "instance_name": (snap.db_overview or {}).get("instance_name", "-") if snap else "-",
            "sql_version": (snap.db_overview or {}).get("product_version", "-") if snap else "-",
            "health": health,
        })

    context = {
        "hours": hours,
        "time_options": [1, 6, 24, 7 * 24],
        "rows": rows,
        "online_count": online_count,
        "offline_count": offline_count,
        "health_counts": health_counts,
    }
    return render(request, "sqlserver_dashboard.html", context)


@login_required(login_url='login')
@role_required(["Admin", "Operator", "Viewer"])
def sqlserver_agent_detail(request, agent_name):
    deny = _deny_if_no_agent_access(request, agent_name)
    if deny is not None:
        return deny
    hours = int(request.GET.get('hours', 24))
    start_time, end_time = get_time_range(hours)

    metrics = AgentMetric.objects.filter(
        agent_name=agent_name,
        timestamp__range=[start_time, end_time]
    ).order_by('-timestamp')
    if not metrics.exists():
        return render(request, "sqlserver_agent_detail.html", {"error": "No SQL Server data found", "agent_name": agent_name})

    chart_rows = list(reversed(list(metrics[:80])))
    chart_data = {
        "timestamps": [local_label(m.timestamp) for m in chart_rows],
        "timestamps_iso": [m.timestamp.isoformat() for m in chart_rows],
        "metric_ids": [m.id for m in chart_rows],
        "db_cpu": [float(m.db_cpu or 0) for m in chart_rows],
        "host_cpu": [float(m.host_cpu or 0) for m in chart_rows],
        "host_memory": [float(m.host_memory or 0) for m in chart_rows],
        "sessions": [int(m.active_sessions or 0) for m in chart_rows],
        "reads_m": [float(m.logical_reads or 0) / 1000000.0 for m in chart_rows],
    }

    latest_metric = metrics.first()
    latest_snapshot = SqlServerDbSnapshot.objects.filter(
        agent_name=agent_name,
        timestamp__range=[start_time, end_time]
    ).order_by('-timestamp').first()
    if latest_snapshot is None:
        latest_snapshot = SqlServerDbSnapshot.objects.filter(agent_name=agent_name).order_by('-timestamp').first()

    top_sql = SqlPerformanceMetric.objects.filter(
        agent_name=agent_name,
        timestamp__range=[start_time, end_time]
    ).order_by('-cpu_time_delta', '-elapsed_time_delta')[:20]

    top_waits = WaitSqlSample.objects.filter(
        agent_name=agent_name,
        timestamp__range=[start_time, end_time]
    ).values('event').annotate(
        total_sessions=Sum('session_count'),
        unique_sql=Count('sql_id', distinct=True)
    ).order_by('-total_sessions')[:20]

    stats = metrics.aggregate(
        avg_db_cpu=Avg('db_cpu'),
        max_db_cpu=Max('db_cpu'),
        avg_host_cpu=Avg('host_cpu'),
        max_host_cpu=Max('host_cpu'),
        avg_sessions=Avg('active_sessions'),
        max_sessions=Max('active_sessions'),
    )

    section_status = {
        "db_overview": "healthy",
        "resource": "healthy",
        "session": "healthy",
        "sql": "healthy",
        "storage": "healthy",
        "dataguard": "healthy",
        "locks": "healthy",
        "background": "healthy",
        "redo": "healthy",
        "backup": "healthy",
        "security": "healthy",
        "alerts": "healthy",
        "config": "healthy",
    }
    health_improvements = []
    snap = latest_snapshot
    if snap:
        ru = snap.resource_utilization or {}
        sa = snap.session_activity or {}
        st = snap.storage or {}
        dg = (snap.dataguard or {}).get("always_on_groups", [])
        lc = snap.locks_contention or {}
        bg = (snap.background_process or {}).get("services", [])
        rd = snap.redo_archive or {}
        bk = snap.backup_sqlserver or {}
        sec = snap.security or {}
        al = snap.alerts or {}
        cfg = snap.configuration or {}

        if float(ru.get("host_cpu_usage_pct") or 0) > 90 or float(ru.get("db_cpu_pct") or 0) > 90:
            section_status["resource"] = "critical"
            health_improvements.append("CPU is high. Review top SQL and OS process contention.")
        elif float(ru.get("host_cpu_usage_pct") or 0) > 75 or float(ru.get("db_cpu_pct") or 0) > 75:
            section_status["resource"] = "warning"
            health_improvements.append("CPU is elevated. Monitor and tune hot SQL.")

        if int(sa.get("blocked_sessions") or 0) > 0:
            section_status["session"] = "warning"
            health_improvements.append("Blocked sessions detected. Investigate blocking chains.")
        if int(sa.get("active_sessions") or 0) > 200:
            section_status["session"] = "critical"
            health_improvements.append("High concurrent activity detected.")

        if len(top_sql) > 0 and int(getattr(top_sql[0], "cpu_time_delta", 0) or 0) > 300000000:
            section_status["sql"] = "warning"
            health_improvements.append("Top SQL CPU delta is high. Validate plans for top SQL IDs.")

        dbs = st.get("databases", []) if isinstance(st, dict) else []
        if any(float(d.get("total_mb") or 0) > 1024 * 1024 for d in dbs):
            section_status["storage"] = "warning"
            health_improvements.append("Large database file footprint detected. Review growth strategy.")

        if dg:
            if any(str(x.get("sync_health", "")).upper() not in ("HEALTHY", "HEALTHY_NORMAL") for x in dg):
                section_status["dataguard"] = "warning"
                health_improvements.append("Always On synchronization health is not fully healthy.")

        if int(lc.get("blocking_locks") or 0) > 0:
            section_status["locks"] = "warning"
            health_improvements.append("Blocking requests detected in SQL Server.")

        if bg and any(str(s.get("status", "")).upper() not in ("RUNNING", "ONLINE") for s in bg):
            section_status["background"] = "warning"
            health_improvements.append("Some SQL Server services are not running.")

        log_space = rd.get("log_space", []) if isinstance(rd, dict) else []
        if any(float(x.get("log_used_pct") or 0) > 90 for x in log_space):
            section_status["redo"] = "critical"
            health_improvements.append("Transaction log usage exceeded 90% on one or more databases.")
        elif any(float(x.get("log_used_pct") or 0) > 80 for x in log_space):
            section_status["redo"] = "warning"
            health_improvements.append("Transaction log usage is elevated.")

        if str(bk.get("last_backup_status") or "").upper() != "COMPLETED":
            section_status["backup"] = "warning"
            health_improvements.append("Latest SQL Server backup status is not confirmed as completed.")

        if int(sec.get("disabled_logins") or 0) > 0 or int(sec.get("no_policy_logins") or 0) > 0:
            section_status["security"] = "warning"
            health_improvements.append("Security baseline issues found in SQL logins.")

        recent_alerts = al.get("recent_alerts", []) if isinstance(al, dict) else []
        if len(recent_alerts) > 0:
            section_status["alerts"] = "warning"
            health_improvements.append("Recent SQL Server alerts found. Review and resolve.")

        non_defaults = cfg.get("non_default_parameters", []) if isinstance(cfg, dict) else []
        if len(non_defaults) > 15:
            section_status["config"] = "warning"
            health_improvements.append("High configuration drift detected in SQL Server settings.")
    else:
        health_improvements.append("No SQL Server snapshot found in selected range; keep agent running.")

    context = {
        "agent_name": agent_name,
        "hours": hours,
        "time_options": [1, 6, 24, 7 * 24],
        "stats": stats,
        "latest_metric": latest_metric,
        "latest_snapshot": latest_snapshot,
        "top_sql": top_sql,
        "top_waits": top_waits,
        "section_status": section_status,
        "health_improvements": health_improvements,
        "chart_data": json.dumps(chart_data),
    }
    return render(request, "sqlserver_agent_detail.html", context)


@login_required(login_url='login')
@role_required(["Admin", "Operator", "Viewer"])
def status_breakdown(request, level):
    hours = int(request.GET.get('hours', 24))
    start_time, end_time = get_time_range(hours)
    level = (level or "").lower()
    if level not in ("healthy", "warning", "critical"):
        level = "warning"

    env_filter = request.GET.get('environment', '').strip()
    os_filter = request.GET.get('os_type', '').strip()
    agent_status_filter = request.GET.get('agent_status', '').strip().lower()
    instance_type_filter = request.GET.get('instance_type', '').strip()

    accessible_names = _accessible_agent_names_for_user(request.user)
    agents_qs = Agent.objects.filter(agent_name__in=accessible_names).order_by('agent_name')
    if env_filter:
        agents_qs = agents_qs.filter(environment=env_filter)
    if os_filter:
        agents_qs = agents_qs.filter(os_type=os_filter)

    now = timezone.now()
    allowed_agent_names = set()
    for agent in agents_qs:
        hb = agent.last_heartbeat
        current_status = "offline"
        if hb and (now - hb).total_seconds() <= 120:
            current_status = "online"
        if agent_status_filter and agent_status_filter != current_status:
            continue
        if instance_type_filter:
            latest_instance = InstanceMetric.objects.filter(agent=agent).order_by('-timestamp').first()
            if not latest_instance or latest_instance.instance_type != instance_type_filter:
                continue
        allowed_agent_names.add(agent.agent_name)

    metrics = AgentMetric.objects.filter(
        timestamp__range=[start_time, end_time],
        agent_name__in=allowed_agent_names
    ).order_by('-timestamp')
    latest_by_agent = {}
    for m in metrics:
        if m.agent_name not in latest_by_agent:
            latest_by_agent[m.agent_name] = m

    rows = []
    for agent_name, metric in latest_by_agent.items():
        agent = Agent.objects.filter(agent_name=agent_name).first()
        hb_age = None
        if agent and agent.last_heartbeat:
            hb_age = (now - agent.last_heartbeat).total_seconds()
        status, _ = get_health_status(metric.db_cpu, metric.host_cpu, metric.host_memory, metric.active_sessions)
        if status != level:
            continue
        reasons = _agent_status_reason_items(metric, hb_age)
        active_incidents = Incident.objects.filter(
            agent__agent_name=agent_name,
            is_active=True
        ).order_by('-start_time')[:5]
        rows.append({
            "agent_name": agent_name,
            "metric_id": metric.id,
            "timestamp": metric.timestamp,
            "db_cpu": metric.db_cpu,
            "host_cpu": metric.host_cpu,
            "host_memory": metric.host_memory,
            "active_sessions": metric.active_sessions,
            "reasons": reasons,
            "incidents": list(active_incidents),
        })

    rows.sort(key=lambda x: (x["db_cpu"], x["host_cpu"], x["host_memory"], x["active_sessions"]), reverse=True)
    context = {
        "level": level,
        "rows": rows,
        "hours": hours,
        "selected_environment": env_filter,
        "selected_os_type": os_filter,
        "selected_agent_status": agent_status_filter,
        "selected_instance_type": instance_type_filter,
        "time_options": [1, 6, 24, 7*24],
    }
    return render(request, "status_breakdown.html", context)


@login_required(login_url='login')
@role_required(["Admin", "Operator", "Viewer"])
def agent_detail(request, agent_name):
    """Drill-down view for specific agent"""
    deny = _deny_if_no_agent_access(request, agent_name)
    if deny is not None:
        return deny
    hours = int(request.GET.get('hours', 24))
    start_time, end_time = get_time_range(hours)
    
    # Get agent metrics
    metrics = AgentMetric.objects.filter(
        agent_name=agent_name,
        timestamp__range=[start_time, end_time]
    ).order_by('-timestamp')
    
    if not metrics.exists():
        return render(
            request,
            "agent_detail_empty.html",
            {
                "error": "No data found in selected time range.",
                "agent_name": agent_name,
                "hours": hours,
                "time_options": [1, 6, 24, 7 * 24],
            },
        )
    
    # Statistics
    stats = metrics.aggregate(
        avg_cpu=Avg('db_cpu'),
        max_cpu=Max('db_cpu'),
        min_cpu=Min('db_cpu'),
        avg_sessions=Avg('active_sessions'),
        max_sessions=Max('active_sessions'),
        avg_reads=Avg('logical_reads'),
        max_reads=Max('logical_reads'),
        avg_host_cpu=Avg('host_cpu'),
        avg_host_memory=Avg('host_memory'),
    )
    
    # Chart data
    chart_metrics = metrics[:50]
    chart_rows = list(reversed(chart_metrics))
    raw_cpu_series = [float(m.db_cpu or 0) for m in chart_rows]
    smoothed_cpu_series = smooth_zero_series(raw_cpu_series)
    chart_data = {
        'timestamps': [local_label(m.timestamp) for m in chart_rows],
        'timestamps_iso': [m.timestamp.isoformat() for m in chart_rows],
        'metric_ids': [m.id for m in chart_rows],
        'db_cpu': smoothed_cpu_series,
        'db_cpu_raw': raw_cpu_series,
        'host_cpu': [m.host_cpu for m in chart_rows],
        'active_sessions': [m.active_sessions for m in chart_rows],
        'host_memory': [m.host_memory for m in chart_rows],
        'logical_reads': [m.logical_reads/1000000 for m in chart_rows],  # In millions
    }
    
    # Issues for this agent
    issues = get_issues(metrics)
    
    # Peak hours analysis
    peak_hours = {}
    for metric in metrics:
        hour = local_label(metric.timestamp, '%H:00')
        if hour not in peak_hours:
            peak_hours[hour] = []
        peak_hours[hour].append(metric.db_cpu)
    
    peak_analysis = {
        hour: {
            'avg': sum(cpus)/len(cpus),
            'max': max(cpus),
            'count': len(cpus)
        }
        for hour, cpus in peak_hours.items()
    }

    latest_system = SystemMetric.objects.filter(
        agent__agent_name=agent_name,
        timestamp__range=[start_time, end_time]
    ).order_by('-timestamp').first()

    oracle_snapshots = OracleDbSnapshot.objects.filter(
        agent_name=agent_name,
        timestamp__range=[start_time, end_time]
    ).order_by('-timestamp')
    latest_oracle_snapshot = oracle_snapshots.first()
    snapshot_range_fallback = False
    if latest_oracle_snapshot is None:
        latest_oracle_snapshot = OracleDbSnapshot.objects.filter(agent_name=agent_name).order_by('-timestamp').first()
        snapshot_range_fallback = latest_oracle_snapshot is not None
        if snapshot_range_fallback:
            oracle_snapshots = OracleDbSnapshot.objects.filter(agent_name=agent_name).order_by('-timestamp')[:120]

    io_trend_points = list(reversed(list(oracle_snapshots[:60])))
    io_chart_data = {
        "timestamps": [local_label(p.timestamp) for p in io_trend_points],
        "timestamps_iso": [p.timestamp.isoformat() for p in io_trend_points],
        "physical_reads_per_sec": [float((p.resource_utilization or {}).get("physical_reads_per_sec", 0)) for p in io_trend_points],
        "physical_writes_per_sec": [float((p.resource_utilization or {}).get("physical_writes_per_sec", 0)) for p in io_trend_points],
        "db_time_per_sec": [float((p.resource_utilization or {}).get("db_time_per_sec", 0)) for p in io_trend_points],
        "health_score": [float(p.health_score or 0) for p in io_trend_points],
    }

    # Lightweight forecast/anomaly baseline
    cpu_series = [float(x) for x in chart_data['db_cpu']]
    host_cpu_series = [float(x) for x in chart_data['host_cpu']]
    session_series = [float(x) for x in chart_data['active_sessions']]
    health_series = io_chart_data["health_score"]

    def moving_avg(vals, n=5):
        if not vals:
            return 0
        tail = vals[-n:] if len(vals) >= n else vals
        return sum(tail) / len(tail)

    def linear_slope(vals):
        n = len(vals)
        if n < 2:
            return 0.0
        x_mean = (n - 1) / 2.0
        y_mean = sum(vals) / n
        num = sum((i - x_mean) * (vals[i] - y_mean) for i in range(n))
        den = sum((i - x_mean) ** 2 for i in range(n))
        return (num / den) if den else 0.0

    def average_interval_seconds(rows):
        if len(rows) < 2:
            return 60.0
        diffs = []
        for i in range(1, len(rows)):
            d = (rows[i].timestamp - rows[i - 1].timestamp).total_seconds()
            if d > 0:
                diffs.append(d)
        return (sum(diffs) / len(diffs)) if diffs else 60.0

    interval_seconds = average_interval_seconds(chart_rows)
    samples_per_day = max(1.0, 86400.0 / interval_seconds)

    cpu_slope = linear_slope(cpu_series)
    host_cpu_slope = linear_slope(host_cpu_series)
    sess_slope = linear_slope(session_series)
    health_slope = linear_slope(health_series)

    cpu_base = moving_avg(cpu_series, 6)
    host_cpu_base = moving_avg(host_cpu_series, 6)
    sess_base = moving_avg(session_series, 6)
    health_base = moving_avg(health_series, 6)

    # 7-day forecast (simple trend + smoothing baseline)
    cpu_forecast = [max(0.0, min(100.0, cpu_base + (cpu_slope * samples_per_day * d))) for d in range(1, 8)]
    host_cpu_forecast = [max(0.0, min(100.0, host_cpu_base + (host_cpu_slope * samples_per_day * d))) for d in range(1, 8)]
    session_forecast = [max(0.0, sess_base + (sess_slope * samples_per_day * d)) for d in range(1, 8)]
    health_forecast = [max(0.0, min(100.0, health_base + (health_slope * samples_per_day * d))) for d in range(1, 8)]

    cpu_anomalies = [i for i, v in enumerate(cpu_series) if v > (moving_avg(cpu_series, 12) * 1.5 if cpu_series else 0) and v > 80]
    host_cpu_anomalies = [i for i, v in enumerate(host_cpu_series) if v > (moving_avg(host_cpu_series, 12) * 1.4 if host_cpu_series else 0) and v > 75]
    session_anomalies = [i for i, v in enumerate(session_series) if v > (moving_avg(session_series, 12) * 1.6 if session_series else 0) and v > 120]

    def days_to_threshold(current, slope_per_day, threshold):
        if slope_per_day <= 0:
            return None
        rem = threshold - current
        if rem <= 0:
            return 0
        days = rem / slope_per_day
        if days > 180:
            return None
        return int(days) + (1 if days % 1 else 0)

    cpu_current = cpu_series[-1] if cpu_series else 0
    host_cpu_current = host_cpu_series[-1] if host_cpu_series else 0
    sess_current = session_series[-1] if session_series else 0
    cpu_slope_per_day = cpu_slope * samples_per_day
    host_cpu_slope_per_day = host_cpu_slope * samples_per_day
    sess_slope_per_day = sess_slope * samples_per_day

    cpu_warn_days = days_to_threshold(cpu_current, cpu_slope_per_day, 80)
    cpu_crit_days = days_to_threshold(cpu_current, cpu_slope_per_day, 95)
    host_cpu_warn_days = days_to_threshold(host_cpu_current, host_cpu_slope_per_day, 75)
    host_cpu_crit_days = days_to_threshold(host_cpu_current, host_cpu_slope_per_day, 90)
    sess_warn_days = days_to_threshold(sess_current, sess_slope_per_day, 150)
    sess_crit_days = days_to_threshold(sess_current, sess_slope_per_day, 200)

    ai_recommendations = []
    if cpu_crit_days is not None and cpu_crit_days <= 7:
        ai_recommendations.append("CPU may cross 95% within 7 days. Start SQL tuning for top CPU SQL IDs and allocate more CPU headroom.")
    elif cpu_warn_days is not None and cpu_warn_days <= 14:
        ai_recommendations.append("CPU may cross 80% in the near term. Plan workload scheduling and session throttling.")
    else:
        ai_recommendations.append("CPU trend is stable. Keep monitoring top SQL and maintain current capacity buffer.")

    if sess_crit_days is not None and sess_crit_days <= 7:
        ai_recommendations.append("Active sessions may exceed 200 within 7 days. Review connection pool limits and burst workloads.")
    elif sess_warn_days is not None and sess_warn_days <= 14:
        ai_recommendations.append("Active sessions may cross 150 soon. Validate application concurrency controls.")
    else:
        ai_recommendations.append("Session growth is under control for now.")

    if len(cpu_anomalies) >= 3:
        ai_recommendations.append("Frequent CPU anomalies detected. Correlate anomaly timestamps with wait events and SQL plan changes.")
    if host_cpu_crit_days is not None and host_cpu_crit_days <= 7:
        ai_recommendations.append("Host CPU may cross 90% within 7 days. Plan compute scaling and OS-level workload balancing.")
    elif host_cpu_warn_days is not None and host_cpu_warn_days <= 14:
        ai_recommendations.append("Host CPU may cross 75% soon. Evaluate headroom before next workload cycle.")
    if len(host_cpu_anomalies) >= 3:
        ai_recommendations.append("Frequent host CPU anomalies detected. Correlate with batch jobs, backup windows, and OS process spikes.")
    if len(session_anomalies) >= 3:
        ai_recommendations.append("Frequent session anomalies detected. Check spikes against deployment/job schedules.")

    ai_confidence = max(45, min(92, int(55 + min(len(cpu_series), 90) * 0.35 - (len(cpu_anomalies) + len(host_cpu_anomalies) + len(session_anomalies)) * 2)))
    if ai_confidence < 60:
        ai_recommendations.append("Prediction confidence is moderate due to volatile behavior. Increase history window for better estimates.")

    action_plan = []

    def add_plan(phase, owner, action, impact, priority):
        action_plan.append({
            "phase": phase,
            "owner": owner,
            "action": action,
            "impact": impact,
            "priority": priority,
        })

    # NOW
    if cpu_crit_days is not None and cpu_crit_days <= 7:
        add_plan("Now", "DBA", "Tune top CPU SQL and validate execution plans for the top 5 SQL IDs.", "Reduce immediate CPU saturation risk.", "Critical")
    if host_cpu_crit_days is not None and host_cpu_crit_days <= 7:
        add_plan("Now", "Infrastructure", "Scale host CPU resources and isolate non-DB high CPU processes.", "Reduce host-level saturation risk.", "Critical")
    if sess_crit_days is not None and sess_crit_days <= 7:
        add_plan("Now", "Application", "Cap connection bursts and enforce pool limits during peak windows.", "Prevent session storms and blocking cascades.", "Critical")
    if len(cpu_anomalies) >= 3 or len(host_cpu_anomalies) >= 3 or len(session_anomalies) >= 3:
        add_plan("Now", "DBA", "Correlate anomaly timestamps with wait events and module-level workload spikes.", "Identify root causes behind recurrent spikes.", "Warning")

    # THIS WEEK
    if cpu_warn_days is not None and cpu_warn_days <= 14:
        add_plan("This Week", "Infrastructure", "Review host CPU headroom and scale VM/compute if sustained growth continues.", "Avoid near-term CPU threshold breaches.", "Warning")
    if host_cpu_warn_days is not None and host_cpu_warn_days <= 14:
        add_plan("This Week", "Infrastructure", "Review host-level CPU utilization by process and rebalance workload placement.", "Prevent compute contention before DB CPU issues escalate.", "Warning")
    if sess_warn_days is not None and sess_warn_days <= 14:
        add_plan("This Week", "Application", "Optimize high-concurrency jobs and stagger heavy batch windows.", "Lower peak concurrent sessions.", "Warning")
    add_plan("This Week", "DBA", "Set alert thresholds for CPU/session early-warning at 75% and 120 sessions.", "Earlier detection before critical breach.", "Info")

    # THIS MONTH
    add_plan("This Month", "DBA", "Create baseline report for top SQL, wait events, and growth trend by module.", "Improves forecasting confidence and RCA speed.", "Info")
    add_plan("This Month", "Infrastructure", "Run capacity review using 30-day trend and define scale trigger points.", "Structured capacity planning and budget readiness.", "Info")

    if not action_plan:
        add_plan("Now", "DBA", "No urgent corrective action required. Continue proactive monitoring.", "Maintain stable performance posture.", "Info")

    ai_data = {
        "forecast_labels": [f"Day +{i}" for i in range(1, 8)],
        "cpu_forecast": cpu_forecast,
        "host_cpu_forecast": host_cpu_forecast,
        "session_forecast": session_forecast,
        "health_forecast": health_forecast,
        "cpu_anomaly_indexes": cpu_anomalies,
        "host_cpu_anomaly_indexes": host_cpu_anomalies,
        "session_anomaly_indexes": session_anomalies,
        "cpu_series": cpu_series,
        "host_cpu_series": host_cpu_series,
        "session_series": session_series,
        "series_labels": chart_data['timestamps'],
        "series_timestamps_iso": chart_data['timestamps_iso'],
        "series_metric_ids": chart_data['metric_ids'],
        "cpu_current": cpu_current,
        "host_cpu_current": host_cpu_current,
        "session_current": sess_current,
        "cpu_slope_per_day": cpu_slope_per_day,
        "host_cpu_slope_per_day": host_cpu_slope_per_day,
        "session_slope_per_day": sess_slope_per_day,
        "cpu_warn_days": cpu_warn_days,
        "cpu_crit_days": cpu_crit_days,
        "host_cpu_warn_days": host_cpu_warn_days,
        "host_cpu_crit_days": host_cpu_crit_days,
        "session_warn_days": sess_warn_days,
        "session_crit_days": sess_crit_days,
        "confidence": ai_confidence,
        "recommendations": ai_recommendations,
        "cpu_anomaly_count": len(cpu_anomalies),
        "host_cpu_anomaly_count": len(host_cpu_anomalies),
        "session_anomaly_count": len(session_anomalies),
        "action_plan": action_plan,
    }

    top_wait_events = WaitSqlSample.objects.filter(
        agent_name=agent_name,
        timestamp__range=[start_time, end_time]
    ).values('event').annotate(
        total_sessions=Sum('session_count'),
        unique_sql=Count('sql_id', distinct=True)
    ).order_by('-total_sessions')[:8]

    top_sql = SqlPerformanceMetric.objects.filter(
        agent_name=agent_name,
        timestamp__range=[start_time, end_time]
    ).order_by('-cpu_time_delta', '-elapsed_time_delta')[:10]

    # AI SQL focus: identify top SQL IDs by cumulative CPU impact in selected range
    sql_window = SqlPerformanceMetric.objects.filter(
        agent_name=agent_name,
        timestamp__range=[start_time, end_time]
    ).order_by('-timestamp')
    total_cpu_window = sql_window.aggregate(total=Sum('cpu_time_delta')).get('total') or 0
    sql_focus_map = {}
    for row in sql_window[:2000]:
        sid = row.sql_id
        if not sid:
            continue
        if sid not in sql_focus_map:
            sql_focus_map[sid] = {
                "sql_id": sid,
                "schema": row.parsing_schema_name or "",
                "module": row.module or "",
                "total_cpu": 0,
                "total_elapsed": 0,
                "total_buffer": 0,
                "samples": 0,
            }
        item = sql_focus_map[sid]
        item["total_cpu"] += int(row.cpu_time_delta or 0)
        item["total_elapsed"] += int(row.elapsed_time_delta or 0)
        item["total_buffer"] += int(row.buffer_gets_delta or 0)
        item["samples"] += 1

    # Wait event correlation by SQL ID in selected range
    wait_rows = WaitSqlSample.objects.filter(
        agent_name=agent_name,
        timestamp__range=[start_time, end_time]
    ).values('sql_id', 'event').annotate(total_sessions=Sum('session_count'))
    wait_by_sql = {}
    for w in wait_rows:
        sid = w.get('sql_id')
        if not sid:
            continue
        if sid not in wait_by_sql:
            wait_by_sql[sid] = []
        wait_by_sql[sid].append((w.get('event') or "", int(w.get('total_sessions') or 0)))

    ai_sql_focus = sorted(sql_focus_map.values(), key=lambda x: x["total_cpu"], reverse=True)[:12]

    def derive_sql_profile(item):
        total_cpu = float(item["total_cpu"] or 0)
        total_elapsed = float(item["total_elapsed"] or 0)
        total_buffer = float(item["total_buffer"] or 0)
        samples = max(int(item["samples"] or 1), 1)
        avg_cpu = total_cpu / samples
        avg_elapsed = total_elapsed / samples
        elapsed_to_cpu = (total_elapsed / total_cpu) if total_cpu > 0 else 0
        buffer_per_cpu = (total_buffer / total_cpu) if total_cpu > 0 else 0

        if elapsed_to_cpu > 2.0 and buffer_per_cpu > 0.05:
            risk = "I/O Heavy"
            hint = "Review access paths and indexing; reduce full scans and high buffer gets."
            kpi = "Buffer gets, physical reads/sec, wait events (User I/O)."
        elif elapsed_to_cpu > 2.0:
            risk = "Wait/Latency Bound"
            hint = "Check wait events for this SQL and investigate lock/network/storage latency."
            kpi = "Elapsed time delta, top waits, blocking sessions."
        elif buffer_per_cpu > 0.08:
            risk = "Logical Read Pressure"
            hint = "Tune predicates/indexes and consider SQL rewrite to reduce buffer gets."
            kpi = "Buffer gets delta and cache hit ratio impact."
        else:
            risk = "CPU Bound"
            hint = "Focus on execution plan efficiency and CPU-intensive operations."
            kpi = "CPU time delta, executions delta, plan stability."

        return {
            "risk_profile": risk,
            "tuning_hint": hint,
            "watch_kpi": kpi,
            "avg_cpu_per_sample": avg_cpu,
            "avg_elapsed_per_sample": avg_elapsed,
            "elapsed_to_cpu_ratio": elapsed_to_cpu,
            "buffer_per_cpu_ratio": buffer_per_cpu,
        }

    for item in ai_sql_focus:
        cpu_pct = (item["total_cpu"] / total_cpu_window * 100.0) if total_cpu_window else 0.0
        # If we optimize this SQL by 30%, estimate proportional overall CPU improvement.
        est_overall_gain_pct = cpu_pct * 0.30
        est_sql_cpu_saved = item["total_cpu"] * 0.30
        item["cpu_pct"] = cpu_pct
        item["est_overall_gain_pct"] = est_overall_gain_pct
        item["est_sql_cpu_saved"] = est_sql_cpu_saved
        if cpu_pct >= 20:
            item["focus_level"] = "Critical"
        elif cpu_pct >= 8:
            item["focus_level"] = "Warning"
        else:
            item["focus_level"] = "Info"
        prof = derive_sql_profile(item)
        item.update(prof)
        item["analysis_confidence"] = min(95, int(45 + item["samples"] * 4 + min(cpu_pct, 30)))
        top_waits = sorted(wait_by_sql.get(item["sql_id"], []), key=lambda x: x[1], reverse=True)[:2]
        item["top_wait_events"] = ", ".join([f"{e} ({c})" for e, c in top_waits]) if top_waits else "-"
        item["priority_score"] = round((cpu_pct * 0.65) + (min(item["samples"], 20) * 0.8), 2)

    ai_sql_summary = {
        "total_cpu_window": total_cpu_window,
        "top3_cpu_pct": sum([x["cpu_pct"] for x in ai_sql_focus[:3]]),
        "max_possible_gain_pct": sum([x["est_overall_gain_pct"] for x in ai_sql_focus[:3]]),
    }
    ai_sql_summary["top5_cpu_pct"] = sum([x["cpu_pct"] for x in ai_sql_focus[:5]])
    ai_sql_summary["max_possible_gain_top5_pct"] = sum([x["est_overall_gain_pct"] for x in ai_sql_focus[:5]])

    fix_queue = []
    for idx, row in enumerate(sorted(ai_sql_focus, key=lambda x: x["priority_score"], reverse=True)[:7], start=1):
        fix_queue.append({
            "rank": idx,
            "sql_id": row["sql_id"],
            "focus_level": row["focus_level"],
            "why_now": f"Contributes {row['cpu_pct']:.1f}% CPU with {row['samples']} samples.",
            "first_action": row["tuning_hint"],
            "expected_gain": f"~{row['est_overall_gain_pct']:.2f}% overall CPU if optimized by 30%.",
            "watch_after_fix": row["watch_kpi"],
            "confidence": row["analysis_confidence"],
        })

    section_status, health_improvements = _assess_agent_sections(latest_oracle_snapshot, top_sql)
    section_label_map = {
        "db_overview": "Database Overview",
        "resource": "Resource Utilization",
        "session": "Session Activity",
        "sql": "SQL Performance",
        "tablespace": "Tablespace & Storage",
        "dataguard": "Data Guard",
        "locks": "Locks & Contention",
        "background": "Background Process",
        "redo": "Redo & Archive",
        "backup": "Backup & RMAN",
        "security": "Security",
        "alerts": "Alerts & Incidents",
        "config": "Configuration",
    }
    section_overview = []
    counts = {"healthy": 0, "warning": 0, "critical": 0}
    for key, label in section_label_map.items():
        sev = section_status.get(key, "healthy")
        counts[sev] = counts.get(sev, 0) + 1
        section_overview.append({"key": key, "label": label, "severity": sev})

    section_hints = {}
    if section_status.get("resource") != "healthy":
        section_hints["resource"] = f"Host CPU avg {float(stats.get('avg_host_cpu') or 0):.1f}% | Host memory avg {float(stats.get('avg_host_memory') or 0):.1f}%"
    if section_status.get("session") != "healthy":
        section_hints["session"] = f"Active sessions peaked at {int(stats.get('max_sessions') or 0)}"
    if section_status.get("sql") != "healthy":
        top_sql_row = top_sql[0] if top_sql else None
        if top_sql_row:
            section_hints["sql"] = f"Top SQL {top_sql_row.sql_id} CPU delta {int(top_sql_row.cpu_time_delta or 0)}"
    if section_status.get("tablespace") != "healthy":
        ts_rows = (latest_oracle_snapshot.tablespace_storage or {}).get("tablespaces", []) if latest_oracle_snapshot else []
        top_ts = sorted(ts_rows, key=lambda x: float(x.get("used_percent") or 0), reverse=True)
        if top_ts:
            section_hints["tablespace"] = f"{top_ts[0].get('tablespace_name', '-')}: {float(top_ts[0].get('used_percent') or 0):.1f}% used"
    if section_status.get("locks") != "healthy":
        section_hints["locks"] = f"Blocking locks: {int(lock_summary.get('blocking_locks') or 0)}"
    if section_status.get("background") != "healthy":
        bad_bg = [p.get("name") for p in ((latest_oracle_snapshot.background_process or {}).get("processes", []) if latest_oracle_snapshot else []) if int(p.get("running_count") or 0) == 0]
        section_hints["background"] = f"Not running: {', '.join(bad_bg[:3])}" if bad_bg else "Background process count abnormal"
    if section_status.get("redo") != "healthy":
        section_hints["redo"] = f"FRA usage {float((latest_oracle_snapshot.redo_archive or {}).get('fra_usage_pct') or 0):.1f}%"
    if section_status.get("backup") != "healthy":
        section_hints["backup"] = f"Last backup status: {str((latest_oracle_snapshot.backup_rman or {}).get('last_backup_status') or '-')}"
    if section_status.get("security") != "healthy":
        sec = (latest_oracle_snapshot.security or {}) if latest_oracle_snapshot else {}
        section_hints["security"] = f"Failed logins 24h: {int(sec.get('failed_login_24h') or 0)} | Locked accounts: {int(sec.get('locked_accounts') or 0)}"
    if section_status.get("alerts") != "healthy":
        alerts_cnt = len((latest_oracle_snapshot.alerts or {}).get("recent_alerts", []) if latest_oracle_snapshot else [])
        section_hints["alerts"] = f"Recent alert log messages: {alerts_cnt}"
    if section_status.get("config") != "healthy":
        cfg = (latest_oracle_snapshot.configuration or {}) if latest_oracle_snapshot else {}
        section_hints["config"] = f"Non-default parameters: {len(cfg.get('non_default_parameters', []) or [])}"

    at_glance_risks = []
    for s in section_overview:
        if s["severity"] != "healthy":
            at_glance_risks.append(f"{s['label']}: {s['severity'].upper()}")
    for i in issues[:4]:
        at_glance_risks.append(f"{str(i.get('type', 'Issue'))}: {str(i.get('description', ''))}")
    for h in health_improvements[:6]:
        at_glance_risks.append(str(h))
    at_glance_risks = at_glance_risks[:12]

    issue_section_map = {
        "High CPU": "resource",
        "High Session Count": "session",
        "High Memory Usage": "resource",
        "High Logical Reads": "sql",
        "High Elapsed Time": "sql",
    }
    issue_rank = {"critical": 3, "warning": 2, "info": 1}
    issue_cards = []
    for i in issues:
        sev = str(i.get("severity", "info")).lower()
        issue_cards.append({
            "type": i.get("type", "Issue"),
            "severity": sev,
            "description": i.get("description", ""),
            "action": i.get("action", ""),
            "section_key": issue_section_map.get(i.get("type", ""), "alerts"),
            "rank": issue_rank.get(sev, 1),
        })
    issue_cards.sort(key=lambda x: x["rank"], reverse=True)

    issue_counts = {
        "critical": sum(1 for i in issue_cards if i["severity"] == "critical"),
        "warning": sum(1 for i in issue_cards if i["severity"] == "warning"),
        "info": sum(1 for i in issue_cards if i["severity"] == "info"),
    }
    primary_issue = issue_cards[0] if issue_cards else None
    hotspot_sections = [s for s in section_overview if s["severity"] != "healthy"][:6]
    apm_attention_score = (
        issue_counts["critical"] * 30
        + issue_counts["warning"] * 15
        + counts.get("critical", 0) * 8
        + counts.get("warning", 0) * 4
    )
    apm_attention_score = max(0, min(100, int(apm_attention_score)))
    if issue_counts["critical"] > 0 or counts.get("critical", 0) > 0:
        apm_attention_state = "Critical"
    elif issue_counts["warning"] > 0 or counts.get("warning", 0) > 0:
        apm_attention_state = "Warning"
    else:
        apm_attention_state = "Healthy"

    # =========================
    # Advanced Agent Insights
    # =========================
    agent_obj = Agent.objects.filter(agent_name=agent_name).first()
    latest_metric = metrics.first()
    metrics_timeline = list(reversed(list(metrics[:500])))

    def metric_spike_score(m):
        return (
            max(float(m.db_cpu or 0) - 70.0, 0.0) * 2.0 +
            max(float(m.host_cpu or 0) - 70.0, 0.0) * 1.7 +
            max(float(m.host_memory or 0) - 70.0, 0.0) * 1.0 +
            max(float(m.active_sessions or 0) - 100.0, 0.0) * 0.25
        )

    scored_spikes = sorted(
        [{"metric": m, "score": round(metric_spike_score(m), 2)} for m in metrics_timeline],
        key=lambda x: x["score"],
        reverse=True
    )
    explain_spike = scored_spikes[0] if scored_spikes else None

    # Top change since last hour vs previous hour
    now_ts = timezone.now()
    l1_start = now_ts - timedelta(hours=1)
    l2_start = now_ts - timedelta(hours=2)
    last_hour_qs = AgentMetric.objects.filter(agent_name=agent_name, timestamp__range=[l1_start, now_ts])
    prev_hour_qs = AgentMetric.objects.filter(agent_name=agent_name, timestamp__range=[l2_start, l1_start])
    last_hour_avg = last_hour_qs.aggregate(
        db_cpu=Avg('db_cpu'),
        host_cpu=Avg('host_cpu'),
        host_memory=Avg('host_memory'),
        active_sessions=Avg('active_sessions'),
        logical_reads=Avg('logical_reads'),
    )
    prev_hour_avg = prev_hour_qs.aggregate(
        db_cpu=Avg('db_cpu'),
        host_cpu=Avg('host_cpu'),
        host_memory=Avg('host_memory'),
        active_sessions=Avg('active_sessions'),
        logical_reads=Avg('logical_reads'),
    )

    def _safe(v):
        return float(v or 0)

    change_rows = []
    for key, label, unit in [
        ("db_cpu", "DB CPU", "%"),
        ("host_cpu", "Host CPU", "%"),
        ("host_memory", "Host Memory", "%"),
        ("active_sessions", "Active Sessions", ""),
        ("logical_reads", "Logical Reads", ""),
    ]:
        cur = _safe(last_hour_avg.get(key))
        prv = _safe(prev_hour_avg.get(key))
        delta = cur - prv
        pct = (delta / prv * 100.0) if prv else (100.0 if cur > 0 else 0.0)
        change_rows.append({
            "metric": label,
            "unit": unit,
            "current": cur,
            "previous": prv,
            "delta": delta,
            "delta_pct": pct,
        })
    change_rows.sort(key=lambda x: abs(x["delta"]), reverse=True)

    # Before vs After window comparison
    def fmt_local(dt):
        if not dt:
            return ""
        return dt.astimezone(timezone.get_current_timezone()).strftime("%Y-%m-%dT%H:%M")

    before_start_raw = request.GET.get("before_start", "")
    before_end_raw = request.GET.get("before_end", "")
    after_start_raw = request.GET.get("after_start", "")
    after_end_raw = request.GET.get("after_end", "")
    fix_at_raw = request.GET.get("fix_at", "")

    before_start = parse_point_time(before_start_raw)
    before_end = parse_point_time(before_end_raw)
    after_start = parse_point_time(after_start_raw)
    after_end = parse_point_time(after_end_raw)
    fix_at = parse_point_time(fix_at_raw)

    compare_error = ""
    compare_result = None

    def window_agg(s, e):
        q = AgentMetric.objects.filter(agent_name=agent_name, timestamp__range=[s, e])
        return q.aggregate(
            samples=Count('id'),
            db_cpu=Avg('db_cpu'),
            host_cpu=Avg('host_cpu'),
            host_memory=Avg('host_memory'),
            active_sessions=Avg('active_sessions'),
            logical_reads=Avg('logical_reads'),
        )

    if before_start and before_end and after_start and after_end:
        if before_end <= before_start or after_end <= after_start:
            compare_error = "Invalid compare window: end must be greater than start."
        else:
            b = window_agg(before_start, before_end)
            a = window_agg(after_start, after_end)
            compare_result = {
                "before": b,
                "after": a,
                "delta_db_cpu": _safe(a.get("db_cpu")) - _safe(b.get("db_cpu")),
                "delta_host_cpu": _safe(a.get("host_cpu")) - _safe(b.get("host_cpu")),
                "delta_memory": _safe(a.get("host_memory")) - _safe(b.get("host_memory")),
                "delta_sessions": _safe(a.get("active_sessions")) - _safe(b.get("active_sessions")),
                "delta_reads": _safe(a.get("logical_reads")) - _safe(b.get("logical_reads")),
            }

    # What improved after fix timestamp (default 60 min window)
    fix_compare = None
    if fix_at:
        pre_s = fix_at - timedelta(minutes=60)
        pre_e = fix_at
        post_s = fix_at
        post_e = fix_at + timedelta(minutes=60)
        pre = window_agg(pre_s, pre_e)
        post = window_agg(post_s, post_e)
        fix_compare = {
            "fix_at": fix_at,
            "pre": pre,
            "post": post,
            "improved_db_cpu": _safe(pre.get("db_cpu")) - _safe(post.get("db_cpu")),
            "improved_host_cpu": _safe(pre.get("host_cpu")) - _safe(post.get("host_cpu")),
            "improved_sessions": _safe(pre.get("active_sessions")) - _safe(post.get("active_sessions")),
        }

    # Blocking tree / lock hints
    blocking_details = []
    if latest_metric:
        wait_at_snapshot = WaitSqlSample.objects.filter(snapshot=latest_metric).values('event', 'sql_id').annotate(
            total_sessions=Sum('session_count')
        ).order_by('-total_sessions')[:20]
        for row in wait_at_snapshot:
            if "lock" in str(row.get("event") or "").lower() or "enq" in str(row.get("event") or "").lower():
                blocking_details.append(row)
    lock_summary = (latest_oracle_snapshot.locks_contention if latest_oracle_snapshot else {}) or {}

    # SQL plan change alerts
    plan_change_alerts = list(
        SqlPerformanceMetric.objects.filter(
            agent_name=agent_name,
            timestamp__range=[start_time, end_time]
        ).exclude(plan_hash_value__isnull=True).exclude(plan_hash_value=0).values('sql_id').annotate(
            plan_count=Count('plan_hash_value', distinct=True),
            samples=Count('id'),
            max_elapsed=Max('elapsed_time_delta'),
            max_cpu=Max('cpu_time_delta'),
        ).filter(plan_count__gt=1).order_by('-plan_count', '-max_elapsed')[:20]
    )

    # Workload heatmap day x hour
    hour_map = defaultdict(lambda: defaultdict(list))
    for m in metrics_timeline:
        day_key = local_label(m.timestamp, "%Y-%m-%d")
        hour_map[day_key][m.timestamp.hour].append(float(m.db_cpu or 0))
    heatmap_rows = []
    for day in sorted(hour_map.keys()):
        cols = []
        for h in range(24):
            vals = hour_map[day].get(h, [])
            avg = (sum(vals) / len(vals)) if vals else 0.0
            cols.append(round(avg, 2))
        heatmap_rows.append({"day": day, "hours": cols})

    # Host process correlation for top spikes
    process_correlation = []
    if agent_obj:
        for row in scored_spikes[:8]:
            m = row["metric"]
            p_rows = ProcessSample.objects.filter(
                agent=agent_obj,
                timestamp__range=[m.timestamp - timedelta(minutes=2), m.timestamp + timedelta(minutes=2)]
            ).order_by('-cpu_percent', '-memory_percent')[:5]
            process_correlation.append({
                "metric": m,
                "score": row["score"],
                "processes": list(p_rows),
            })

    # Capacity headroom cards
    curr_db_cpu = float(getattr(latest_metric, "db_cpu", 0) or 0)
    curr_host_cpu = float(getattr(latest_metric, "host_cpu", 0) or 0)
    curr_mem = float(getattr(latest_metric, "host_memory", 0) or 0)
    curr_sess = float(getattr(latest_metric, "active_sessions", 0) or 0)
    capacity_headroom = {
        "db_cpu_to_80": max(0.0, 80.0 - curr_db_cpu),
        "db_cpu_to_95": max(0.0, 95.0 - curr_db_cpu),
        "host_cpu_to_75": max(0.0, 75.0 - curr_host_cpu),
        "host_cpu_to_90": max(0.0, 90.0 - curr_host_cpu),
        "memory_to_85": max(0.0, 85.0 - curr_mem),
        "sessions_to_150": max(0.0, 150.0 - curr_sess),
        "sessions_to_200": max(0.0, 200.0 - curr_sess),
    }

    # Runbook suggestions
    runbook_actions = []
    if curr_db_cpu > 90 or curr_host_cpu > 90:
        runbook_actions.append(("Critical", "Reduce CPU pressure", "Tune top SQL + cap concurrency + check host processes."))
    if curr_sess > 150:
        runbook_actions.append(("Warning", "Control sessions", "Review app pool settings and stagger heavy jobs."))
    if lock_summary.get("blocking_locks", 0):
        runbook_actions.append(("Warning", "Resolve blocking", "Identify blocking sessions and long transactions."))
    if plan_change_alerts:
        runbook_actions.append(("Info", "Check plan changes", "Validate plan stability for SQL IDs with multiple plan hash values."))
    if not runbook_actions:
        runbook_actions.append(("Info", "No urgent issue", "Continue monitoring; keep weekly RCA review."))

    # SLA impact view
    sla_month = timezone.now().strftime("%Y-%m")
    sla_obj = SLASummary.objects.filter(agent=agent_obj, month=sla_month).first() if agent_obj else None
    downtime_in_window = DowntimeHistory.objects.filter(
        agent=agent_obj,
        down_start__lt=end_time
    ) if agent_obj else DowntimeHistory.objects.none()
    total_window_downtime = 0
    for d in downtime_in_window:
        d_end = d.recovered_at or end_time
        os = max(d.down_start, start_time)
        oe = min(d_end, end_time)
        if oe > os:
            total_window_downtime += int((oe - os).total_seconds())
    sla_impact = {
        "month": sla_month,
        "uptime_pct": float(getattr(sla_obj, "uptime_percentage", 100.0) or 100.0),
        "month_downtime_sec": int(getattr(sla_obj, "total_downtime_seconds", 0) or 0),
        "window_downtime_sec": total_window_downtime,
    }

    # Data quality indicators
    data_quality = {
        "samples": len(metrics_timeline),
        "avg_interval_sec": 0.0,
        "missing_intervals_est": 0,
        "last_sample_age_sec": 0,
        "stale": False,
    }
    if metrics_timeline:
        intervals = []
        for i in range(1, len(metrics_timeline)):
            d = (metrics_timeline[i].timestamp - metrics_timeline[i - 1].timestamp).total_seconds()
            if d > 0:
                intervals.append(d)
        avg_i = (sum(intervals) / len(intervals)) if intervals else 60.0
        data_quality["avg_interval_sec"] = avg_i
        miss = 0
        for d in intervals:
            if d > (avg_i * 1.8):
                miss += int(d // avg_i) - 1
        data_quality["missing_intervals_est"] = max(0, miss)
        last_age = (timezone.now() - metrics_timeline[-1].timestamp).total_seconds()
        data_quality["last_sample_age_sec"] = int(last_age)
        data_quality["stale"] = last_age > max(180, avg_i * 3)

    # Anomaly timeline
    anomaly_timeline = []
    for idx in cpu_anomalies:
        if idx < len(chart_rows):
            m = chart_rows[idx]
            anomaly_timeline.append({"type": "DB CPU", "timestamp": m.timestamp, "metric_id": m.id, "value": float(m.db_cpu or 0)})
    for idx in host_cpu_anomalies:
        if idx < len(chart_rows):
            m = chart_rows[idx]
            anomaly_timeline.append({"type": "Host CPU", "timestamp": m.timestamp, "metric_id": m.id, "value": float(m.host_cpu or 0)})
    for idx in session_anomalies:
        if idx < len(chart_rows):
            m = chart_rows[idx]
            anomaly_timeline.append({"type": "Sessions", "timestamp": m.timestamp, "metric_id": m.id, "value": float(m.active_sessions or 0)})
    anomaly_timeline.sort(key=lambda x: x["timestamp"], reverse=True)

    # Bookmark candidates (highest impact snapshots)
    bookmark_candidates = [
        {
            "metric_id": s["metric"].id,
            "timestamp": s["metric"].timestamp.isoformat(),
            "db_cpu": float(s["metric"].db_cpu or 0),
            "host_cpu": float(s["metric"].host_cpu or 0),
            "sessions": int(s["metric"].active_sessions or 0),
            "score": s["score"],
        }
        for s in scored_spikes[:15]
    ]
    
    context = {
        'agent_name': agent_name,
        'metrics': metrics[:20],
        'stats': stats,
        'chart_data': json.dumps(chart_data),
        'issues': issues,
        'peak_analysis': sorted(peak_analysis.items()),
        'hours': hours,
        'time_options': [1, 6, 24, 7*24],
        'total_records': metrics.count(),
        'latest_system': latest_system,
        'latest_oracle_snapshot': latest_oracle_snapshot,
        'top_wait_events': top_wait_events,
        'top_sql': top_sql,
        'io_chart_data': json.dumps(io_chart_data),
        'ai_data': ai_data,
        'ai_data_json': json.dumps(ai_data),
        'ai_sql_focus': ai_sql_focus,
        'ai_sql_summary': ai_sql_summary,
        'ai_sql_fix_queue': fix_queue,
        'db_cpu_zero_points': sum(1 for x in raw_cpu_series if float(x or 0) <= 0),
        'chart_data_max_host_memory': stats.get('max_host_memory') if isinstance(stats, dict) else 0,
        'snapshot_range_fallback': snapshot_range_fallback,
        'section_status': section_status,
        'health_improvements': health_improvements,
        'section_overview': section_overview,
        'section_severity_counts': counts,
        'section_hints': section_hints,
        'at_glance_risks': at_glance_risks,
        'explain_spike': explain_spike,
        'top_change_rows': change_rows,
        'before_start_input': before_start_raw or "",
        'before_end_input': before_end_raw or "",
        'after_start_input': after_start_raw or "",
        'after_end_input': after_end_raw or "",
        'compare_error': compare_error,
        'compare_result': compare_result,
        'fix_at_input': fix_at_raw or "",
        'fix_compare': fix_compare,
        'lock_summary': lock_summary,
        'blocking_details': blocking_details,
        'plan_change_alerts': plan_change_alerts,
        'heatmap_rows': heatmap_rows,
        'process_correlation': process_correlation,
        'capacity_headroom': capacity_headroom,
        'runbook_actions': runbook_actions,
        'sla_impact': sla_impact,
        'data_quality': data_quality,
        'anomaly_timeline': anomaly_timeline[:80],
        'bookmark_candidates_json': json.dumps(bookmark_candidates),
        'issue_cards': issue_cards[:6],
        'issue_counts': issue_counts,
        'primary_issue': primary_issue,
        'hotspot_sections': hotspot_sections,
        'apm_attention_score': apm_attention_score,
        'apm_attention_state': apm_attention_state,
    }
    
    return render(request, 'agent_detail.html', context)


@login_required(login_url='login')
@role_required(["Admin", "Operator", "Viewer"])
def agent_time_drilldown(request, agent_name):
    deny = _deny_if_no_agent_access(request, agent_name)
    if deny is not None:
        return deny
    at = request.GET.get('at')
    metric_id = request.GET.get('metric_id')
    metric = request.GET.get('metric', 'db_cpu')
    minutes = int(request.GET.get('minutes', 10))

    center_time = parse_point_time(at) or timezone.now()
    half_window = max(minutes // 2, 1)
    window_start = center_time - timedelta(minutes=half_window)
    window_end = center_time + timedelta(minutes=half_window)

    selected_metric = None
    if metric_id:
        try:
            selected_metric = AgentMetric.objects.filter(agent_name=agent_name, id=int(metric_id)).first()
        except (TypeError, ValueError):
            selected_metric = None

    if selected_metric is None:
        selected_metric = AgentMetric.objects.filter(
            agent_name=agent_name,
            timestamp__range=[window_start, window_end]
        ).order_by('timestamp').first()

    if selected_metric is None:
        selected_metric = AgentMetric.objects.filter(agent_name=agent_name).order_by('-timestamp').first()

    # Point-accurate drilldown: bind SQL/wait rows to the selected metric snapshot only.
    if selected_metric:
        center_time = selected_metric.timestamp
        window_start = center_time
        window_end = center_time

    metric_rows = AgentMetric.objects.filter(id=selected_metric.id) if selected_metric else AgentMetric.objects.none()

    stats = metric_rows.aggregate(
        db_cpu_avg=Avg('db_cpu'),
        db_cpu_max=Max('db_cpu'),
        host_cpu_avg=Avg('host_cpu'),
        host_cpu_max=Max('host_cpu'),
        sessions_avg=Avg('active_sessions'),
        sessions_max=Max('active_sessions'),
        reads_avg=Avg('logical_reads'),
        reads_max=Max('logical_reads'),
    )

    sql_rows = SqlPerformanceMetric.objects.filter(snapshot=selected_metric) if selected_metric else SqlPerformanceMetric.objects.none()
    if metric == 'db_cpu':
        sql_rows = sql_rows.order_by('-cpu_time_delta', '-elapsed_time_delta')
    elif metric == 'logical_reads':
        sql_rows = sql_rows.order_by('-buffer_gets_delta', '-disk_reads_delta')
    elif metric == 'active_sessions':
        sql_rows = sql_rows.order_by('-elapsed_time_delta', '-cpu_time_delta')
    else:
        sql_rows = sql_rows.order_by('-elapsed_time_delta', '-cpu_time_delta')

    sql_rows = list(sql_rows[:30])

    wait_events = list(WaitSqlSample.objects.filter(snapshot=selected_metric).values('event').annotate(
        total_sessions=Sum('session_count'),
        unique_sql=Count('sql_id', distinct=True),
    ).order_by('-total_sessions')[:20])

    wait_classes = list(WaitSqlSample.objects.filter(snapshot=selected_metric).values('wait_class').annotate(
        total_sessions=Sum('session_count'),
        unique_sql=Count('sql_id', distinct=True),
    ).order_by('-total_sessions')[:10])

    total_sql_cpu = sum(int(getattr(s, 'cpu_time_delta', 0) or 0) for s in sql_rows)
    total_sql_elapsed = sum(int(getattr(s, 'elapsed_time_delta', 0) or 0) for s in sql_rows)
    total_sql_buffer = sum(int(getattr(s, 'buffer_gets_delta', 0) or 0) for s in sql_rows)
    total_sql_disk = sum(int(getattr(s, 'disk_reads_delta', 0) or 0) for s in sql_rows)

    sql_contributors = []
    for s in sql_rows[:10]:
        cpu_val = int(getattr(s, 'cpu_time_delta', 0) or 0)
        elapsed_val = int(getattr(s, 'elapsed_time_delta', 0) or 0)
        buffer_val = int(getattr(s, 'buffer_gets_delta', 0) or 0)
        sql_contributors.append({
            "sql_id": s.sql_id,
            "schema": s.parsing_schema_name or "-",
            "module": s.module or "-",
            "cpu_delta": cpu_val,
            "elapsed_delta": elapsed_val,
            "buffer_delta": buffer_val,
            "cpu_pct": (cpu_val / total_sql_cpu * 100.0) if total_sql_cpu else 0.0,
            "elapsed_pct": (elapsed_val / total_sql_elapsed * 100.0) if total_sql_elapsed else 0.0,
            "buffer_pct": (buffer_val / total_sql_buffer * 100.0) if total_sql_buffer else 0.0,
        })

    top_wait_event = wait_events[0] if wait_events else None
    top_wait_class = wait_classes[0] if wait_classes else None
    top_sql = sql_rows[0] if sql_rows else None

    rca_findings = []
    if metric == 'db_cpu':
        if top_sql:
            rca_findings.append(
                f"Top SQL {top_sql.sql_id} contributes {(int(top_sql.cpu_time_delta or 0) / total_sql_cpu * 100.0) if total_sql_cpu else 0:.1f}% of SQL CPU delta in this snapshot."
            )
        if top_wait_class and str(top_wait_class.get('wait_class') or '').upper() not in ('CPU', 'ON CPU'):
            rca_findings.append(
                f"Dominant wait class is {top_wait_class.get('wait_class')} with {int(top_wait_class.get('total_sessions') or 0)} waiting sessions."
            )
    elif metric == 'host_cpu':
        if top_sql and total_sql_cpu > 0:
            rca_findings.append(
                f"Database workload is active: top SQL {top_sql.sql_id} contributes {(int(top_sql.cpu_time_delta or 0) / total_sql_cpu * 100.0):.1f}% of SQL CPU delta."
            )
        if top_wait_event:
            rca_findings.append(
                f"Top wait event at this time is {top_wait_event.get('event')} ({int(top_wait_event.get('total_sessions') or 0)} sessions)."
            )
        rca_findings.append("If host CPU is high but SQL CPU share is low, check OS process list for non-DB consumers.")
    elif metric == 'active_sessions':
        if top_wait_event:
            rca_findings.append(
                f"Session pressure aligns with wait event {top_wait_event.get('event')} ({int(top_wait_event.get('total_sessions') or 0)} waiting sessions)."
            )
        if top_sql:
            rca_findings.append(f"Start with SQL ID {top_sql.sql_id} and validate plan/runtime stats.")
    elif metric == 'logical_reads':
        if top_sql:
            rca_findings.append(
                f"Top SQL {top_sql.sql_id} drives {(int(top_sql.buffer_gets_delta or 0) / total_sql_buffer * 100.0) if total_sql_buffer else 0:.1f}% of buffer gets."
            )
        rca_findings.append("Focus index/selectivity and reduce unnecessary full scans for high-read SQL.")
    else:
        if top_wait_class:
            rca_findings.append(
                f"Dominant wait class is {top_wait_class.get('wait_class')} with {int(top_wait_class.get('total_sessions') or 0)} sessions."
            )
        if top_sql:
            rca_findings.append(f"Top SQL candidate for investigation: {top_sql.sql_id}.")

    wait_sql_links = []
    if selected_metric:
        for row in WaitSqlSample.objects.filter(snapshot=selected_metric).values('event', 'sql_id').annotate(
            total_sessions=Sum('session_count')
        ).order_by('-total_sessions')[:30]:
            wait_sql_links.append({
                "event": row.get("event"),
                "sql_id": row.get("sql_id"),
                "total_sessions": int(row.get("total_sessions") or 0),
            })

    used_fallback = False
    fallback_time = None

    values = []
    for m in metric_rows:
        if metric == 'db_cpu':
            values.append(m.db_cpu)
        elif metric == 'host_cpu':
            values.append(m.host_cpu)
        elif metric == 'active_sessions':
            values.append(m.active_sessions)
        elif metric == 'logical_reads':
            values.append(m.logical_reads)
        else:
            values.append(m.host_memory)

    chart_data = {
        'labels': [local_label(m.timestamp, '%Y-%m-%d %H:%M:%S') for m in metric_rows],
        'values': values,
    }

    context = {
        'agent_name': agent_name,
        'metric': metric,
        'center_time': center_time,
        'window_start': window_start,
        'window_end': window_end,
        'selected_metric': selected_metric,
        'used_fallback': used_fallback,
        'fallback_time': fallback_time,
        'metric_rows': metric_rows,
        'sql_rows': sql_rows,
        'wait_events': wait_events,
        'wait_classes': wait_classes,
        'sql_contributors': sql_contributors,
        'wait_sql_links': wait_sql_links,
        'rca_findings': rca_findings,
        'total_sql_cpu': total_sql_cpu,
        'total_sql_elapsed': total_sql_elapsed,
        'total_sql_buffer': total_sql_buffer,
        'total_sql_disk': total_sql_disk,
        'stats': stats,
        'chart_data': json.dumps(chart_data),
    }
    return render(request, 'agent_time_drilldown.html', context)


@login_required(login_url='login')
@role_required(["Admin", "Operator", "Viewer"])
def issue_analysis(request):
    """Issue drill-down analysis view"""
    hours = int(request.GET.get('hours', 24))
    issue_type = request.GET.get('type', None)
    agent_name = request.GET.get('agent', None)
    
    start_time, end_time = get_time_range(hours)
    
    accessible_names = _accessible_agent_names_for_user(request.user)

    # Base query
    metrics_qs = AgentMetric.objects.filter(
        timestamp__range=[start_time, end_time],
        agent_name__in=accessible_names,
    ).order_by('-timestamp')
    
    # Filter by agent if specified
    if agent_name:
        if agent_name not in accessible_names:
            return HttpResponseForbidden("Insufficient permissions")
        metrics_qs = metrics_qs.filter(agent_name=agent_name)
    
    # Get problematic metrics based on issue type
    problematic = []
    
    if issue_type == 'high_cpu':
        problematic = metrics_qs.filter(db_cpu__gt=80).order_by('-db_cpu')[:30]
        title = 'High CPU Usage Analysis'
    elif issue_type == 'high_sessions':
        problematic = metrics_qs.filter(active_sessions__gt=150).order_by('-active_sessions')[:30]
        title = 'High Session Count Analysis'
    elif issue_type == 'high_memory':
        problematic = metrics_qs.filter(host_memory__gt=75).order_by('-host_memory')[:30]
        title = 'High Memory Usage Analysis'
    elif issue_type == 'high_reads':
        problematic = metrics_qs.filter(logical_reads__gt=100000000).order_by('-logical_reads')[:30]
        title = 'High Logical Reads Analysis'
    elif issue_type == 'elapsed':
        elapsed_qs = SqlPerformanceMetric.objects.filter(
            timestamp__range=[start_time, end_time],
            agent_name__in=accessible_names,
        )
        if agent_name:
            elapsed_qs = elapsed_qs.filter(agent_name=agent_name)
        problematic = AgentMetric.objects.filter(
            timestamp__in=elapsed_qs.filter(elapsed_time_delta__gt=5000000).values('timestamp')
        ).filter(
            agent_name__in=accessible_names
        ).order_by('-timestamp')[:30]
        title = 'High Elapsed Time Analysis'
    else:
        # Show all critical events
        problematic = metrics_qs.filter(
            Q(db_cpu__gt=80) | Q(active_sessions__gt=150) | Q(host_memory__gt=75)
        ).order_by('-timestamp')[:30]
        title = 'Critical Performance Events'
    
    # Get agents for filter
    agents_qs = AgentMetric.objects.filter(agent_name__in=accessible_names).values('agent_name').distinct()
    agents = [a['agent_name'] for a in agents_qs]

    # Wait event summary for drill-down
    wait_event_qs = WaitSqlSample.objects.filter(timestamp__range=[start_time, end_time], agent_name__in=accessible_names)
    if agent_name:
        wait_event_qs = wait_event_qs.filter(agent_name=agent_name)
    top_wait_events = wait_event_qs.values('event').annotate(
        total_sessions=Sum('session_count'),
        unique_sql=Count('sql_id', distinct=True),
    ).order_by('-total_sessions')[:15]
    
    # Timeline chart
    chart_data = {
        'timestamps': [local_label(m.timestamp) for m in reversed(problematic[:20])],
        'values': [
            getattr(
                m,
                'db_cpu' if issue_type == 'high_cpu' else
                'active_sessions' if issue_type == 'high_sessions' else
                'logical_reads' if issue_type == 'high_reads' else
                'host_memory'
            )
            for m in reversed(problematic[:20])
        ]
    }
    
    context = {
        'title': title,
        'issue_type': issue_type,
        'problematic_metrics': problematic,
        'chart_data': json.dumps(chart_data),
        'top_wait_events': top_wait_events,
        'agents': agents,
        'selected_agent': agent_name,
        'hours': hours,
        'time_options': [1, 6, 24, 7*24],
    }
    
    return render(request, 'issue_analysis.html', context)


@login_required(login_url='login')
@role_required(["Admin", "Operator", "Viewer"])
def root_cause_detail(request):
    issue_type = request.GET.get('issue_type', 'high_cpu')
    agent_name = request.GET.get('agent')
    event_name = request.GET.get('event')
    at = request.GET.get('at')

    accessible_names = _accessible_agent_names_for_user(request.user)
    if agent_name and agent_name not in accessible_names:
        return HttpResponseForbidden("Insufficient permissions")

    try:
        center_time = datetime.fromisoformat(at) if at else None
    except ValueError:
        center_time = None

    if center_time is None:
        latest_wait = WaitSqlSample.objects.filter(agent_name__in=accessible_names).order_by('-timestamp').first()
        latest_sql = SqlPerformanceMetric.objects.filter(agent_name__in=accessible_names).order_by('-timestamp').first()
        center_time = (latest_wait.timestamp if latest_wait else None) or (latest_sql.timestamp if latest_sql else None) or datetime.now()

    window_start = center_time - timedelta(minutes=5)
    window_end = center_time + timedelta(minutes=5)

    sql_qs = SqlPerformanceMetric.objects.filter(
        timestamp__range=[window_start, window_end],
        agent_name__in=accessible_names,
    )
    wait_sql_qs = WaitSqlSample.objects.filter(
        timestamp__range=[window_start, window_end],
        agent_name__in=accessible_names,
    )

    if agent_name:
        sql_qs = sql_qs.filter(agent_name=agent_name)
        wait_sql_qs = wait_sql_qs.filter(agent_name=agent_name)

    if issue_type == 'high_cpu':
        sql_qs = sql_qs.order_by('-cpu_time_delta', '-elapsed_time_delta')
        title = 'CPU Spike Root Cause'
        metric_label = 'CPU Delta (microseconds)'
    elif issue_type == 'high_reads':
        sql_qs = sql_qs.order_by('-buffer_gets_delta', '-disk_reads_delta')
        title = 'Logical Reads Spike Root Cause'
        metric_label = 'Buffer Gets Delta'
    elif issue_type == 'wait_event':
        sql_qs = sql_qs.order_by('-elapsed_time_delta', '-cpu_time_delta')
        title = 'Wait Event Root Cause'
        metric_label = 'Elapsed Time Delta (microseconds)'
    elif issue_type == 'elapsed':
        sql_qs = sql_qs.order_by('-elapsed_time_delta', '-cpu_time_delta')
        title = 'Elapsed Time Spike Root Cause'
        metric_label = 'Elapsed Time Delta (microseconds)'
    else:
        sql_qs = sql_qs.order_by('-elapsed_time_delta', '-cpu_time_delta')
        title = 'Performance Spike Root Cause'
        metric_label = 'Elapsed Time Delta (microseconds)'

    wait_breakdown = wait_sql_qs.values('event').annotate(
        total_sessions=Sum('session_count'),
        unique_sql=Count('sql_id', distinct=True),
    ).order_by('-total_sessions')[:20]

    event_sql = []
    if event_name:
        event_sql = wait_sql_qs.filter(event=event_name).values('sql_id').annotate(
            total_sessions=Sum('session_count')
        ).order_by('-total_sessions')[:30]

    top_sql = sql_qs[:30]
    chart_data = {
        'labels': [s.sql_id for s in top_sql[:10]],
        'values': [
            s.cpu_time_delta if issue_type == 'high_cpu'
            else s.buffer_gets_delta if issue_type == 'high_reads'
            else s.elapsed_time_delta
            for s in top_sql[:10]
        ],
    }

    context = {
        'title': title,
        'issue_type': issue_type,
        'agent_name': agent_name,
        'event_name': event_name,
        'center_time': center_time,
        'window_start': window_start,
        'window_end': window_end,
        'top_sql': top_sql,
        'wait_breakdown': wait_breakdown,
        'event_sql': event_sql,
        'metric_label': metric_label,
        'chart_data': json.dumps(chart_data),
    }
    return render(request, 'root_cause_detail.html', context)


@login_required(login_url='login')
@role_required(["Admin", "Operator", "Viewer"])
def sql_detail(request, sql_id):
    agent_name = request.GET.get('agent')
    accessible_names = _accessible_agent_names_for_user(request.user)
    if agent_name and agent_name not in accessible_names:
        return HttpResponseForbidden("Insufficient permissions")
    hours = int(request.GET.get('hours', 24))
    start_time, end_time = get_time_range(hours)

    sql_qs = SqlPerformanceMetric.objects.filter(
        sql_id=sql_id,
        timestamp__range=[start_time, end_time],
        agent_name__in=accessible_names,
    ).order_by('-timestamp')
    if agent_name:
        sql_qs = sql_qs.filter(agent_name=agent_name)

    latest = sql_qs.first()
    sql_text = (latest.sql_text if latest else "") or ""
    plan_hash_value = getattr(latest, "plan_hash_value", None)
    module_name = getattr(latest, "module", "") or ""
    schema_name = getattr(latest, "parsing_schema_name", "") or ""

    stats = sql_qs.aggregate(
        total_exec=Sum('executions_delta'),
        total_elapsed=Sum('elapsed_time_delta'),
        total_cpu=Sum('cpu_time_delta'),
        total_buffer_gets=Sum('buffer_gets_delta'),
        total_disk_reads=Sum('disk_reads_delta'),
        max_elapsed=Max('elapsed_time_delta'),
        max_cpu=Max('cpu_time_delta'),
    )

    total_exec = int(stats.get('total_exec') or 0)
    total_elapsed = float(stats.get('total_elapsed') or 0)
    total_cpu = float(stats.get('total_cpu') or 0)
    total_buffer = float(stats.get('total_buffer_gets') or 0)
    total_disk = float(stats.get('total_disk_reads') or 0)

    per_exec = {
        "elapsed_per_exec": (total_elapsed / total_exec) if total_exec else 0.0,
        "cpu_per_exec": (total_cpu / total_exec) if total_exec else 0.0,
        "buffer_per_exec": (total_buffer / total_exec) if total_exec else 0.0,
        "disk_per_exec": (total_disk / total_exec) if total_exec else 0.0,
    }

    # Wait profile for this SQL in selected range
    wait_qs = WaitSqlSample.objects.filter(
        sql_id=sql_id,
        timestamp__range=[start_time, end_time],
        agent_name__in=accessible_names,
    )
    if agent_name:
        wait_qs = wait_qs.filter(agent_name=agent_name)
    wait_profile = list(
        wait_qs.values('event', 'wait_class').annotate(
            total_sessions=Sum('session_count'),
            samples=Count('id')
        ).order_by('-total_sessions')[:20]
    )
    total_wait_sessions = sum(int(w.get("total_sessions") or 0) for w in wait_profile)
    for w in wait_profile:
        w["share_pct"] = (float(w.get("total_sessions") or 0) / total_wait_sessions * 100.0) if total_wait_sessions else 0.0

    # Plan timeline and change tracking
    plan_timeline = list(
        sql_qs.exclude(plan_hash_value__isnull=True).exclude(plan_hash_value=0)
        .values('plan_hash_value')
        .annotate(
            first_seen=Min('timestamp'),
            last_seen=Max('timestamp'),
            samples=Count('id'),
            total_elapsed=Sum('elapsed_time_delta'),
            total_cpu=Sum('cpu_time_delta'),
            total_exec=Sum('executions_delta'),
        )
        .order_by('-last_seen')
    )
    for p in plan_timeline:
        p_exec = float(p.get("total_exec") or 0)
        p["elapsed_per_exec"] = (float(p.get("total_elapsed") or 0) / p_exec) if p_exec else 0.0
        p["cpu_per_exec"] = (float(p.get("total_cpu") or 0) / p_exec) if p_exec else 0.0
    plan_change_count = len(plan_timeline)

    # Regression detector using first-half vs second-half elapsed/cpu per exec
    trend_rows_desc = list(sql_qs[:200])
    trend_rows = list(reversed(trend_rows_desc))
    regression = {
        "status": "Stable",
        "severity": "Info",
        "details": "No strong regression signal in selected range.",
        "elapsed_ratio": 1.0,
        "cpu_ratio": 1.0,
    }
    if len(trend_rows) >= 6:
        mid = len(trend_rows) // 2
        early = trend_rows[:mid]
        late = trend_rows[mid:]

        def avg_per_exec(rows, field):
            total_f = sum(float(getattr(r, field, 0) or 0) for r in rows)
            total_e = sum(float(getattr(r, "executions_delta", 0) or 0) for r in rows)
            return (total_f / total_e) if total_e else 0.0

        early_elapsed = avg_per_exec(early, "elapsed_time_delta")
        late_elapsed = avg_per_exec(late, "elapsed_time_delta")
        early_cpu = avg_per_exec(early, "cpu_time_delta")
        late_cpu = avg_per_exec(late, "cpu_time_delta")

        elapsed_ratio = (late_elapsed / early_elapsed) if early_elapsed > 0 else 1.0
        cpu_ratio = (late_cpu / early_cpu) if early_cpu > 0 else 1.0
        regression["elapsed_ratio"] = elapsed_ratio
        regression["cpu_ratio"] = cpu_ratio

        if elapsed_ratio >= 1.8 or cpu_ratio >= 1.8:
            regression["status"] = "Regressed"
            regression["severity"] = "Critical"
            regression["details"] = "Per-execution elapsed/CPU increased significantly in the second half of the selected range."
        elif elapsed_ratio >= 1.35 or cpu_ratio >= 1.35:
            regression["status"] = "Degrading"
            regression["severity"] = "Warning"
            regression["details"] = "Per-execution cost is trending up; validate plan stability and wait profile."

    # Before/after compare windows for this SQL
    before_start_raw = request.GET.get("before_start", "")
    before_end_raw = request.GET.get("before_end", "")
    after_start_raw = request.GET.get("after_start", "")
    after_end_raw = request.GET.get("after_end", "")
    compare_error = ""
    compare_sql = None

    base_sql_qs = SqlPerformanceMetric.objects.filter(sql_id=sql_id)
    if agent_name:
        base_sql_qs = base_sql_qs.filter(agent_name=agent_name)

    bs = parse_point_time(before_start_raw)
    be = parse_point_time(before_end_raw)
    afs = parse_point_time(after_start_raw)
    afe = parse_point_time(after_end_raw)

    def agg_window(qs, s, e):
        out = qs.filter(timestamp__range=[s, e]).aggregate(
            total_exec=Sum('executions_delta'),
            total_elapsed=Sum('elapsed_time_delta'),
            total_cpu=Sum('cpu_time_delta'),
            total_buffer=Sum('buffer_gets_delta'),
            total_disk=Sum('disk_reads_delta'),
            samples=Count('id'),
        )
        execs = float(out.get("total_exec") or 0)
        out["elapsed_per_exec"] = (float(out.get("total_elapsed") or 0) / execs) if execs else 0.0
        out["cpu_per_exec"] = (float(out.get("total_cpu") or 0) / execs) if execs else 0.0
        return out

    if bs and be and afs and afe:
        if be <= bs or afe <= afs:
            compare_error = "Invalid compare windows: end time must be greater than start time."
        else:
            b = agg_window(base_sql_qs, bs, be)
            a = agg_window(base_sql_qs, afs, afe)
            compare_sql = {
                "before": b,
                "after": a,
                "delta_elapsed_per_exec": float(a.get("elapsed_per_exec") or 0) - float(b.get("elapsed_per_exec") or 0),
                "delta_cpu_per_exec": float(a.get("cpu_per_exec") or 0) - float(b.get("cpu_per_exec") or 0),
            }

    # Fix impact estimate: SQL CPU share in selected range
    fix_impact = None
    if agent_name:
        total_agent_cpu = SqlPerformanceMetric.objects.filter(
            agent_name=agent_name,
            timestamp__range=[start_time, end_time]
        ).aggregate(total=Sum('cpu_time_delta')).get("total") or 0
        sql_cpu = total_cpu
        cpu_share = (sql_cpu / float(total_agent_cpu) * 100.0) if total_agent_cpu else 0.0
        fix_impact = {
            "sql_cpu_share_pct": cpu_share,
            "est_gain_10pct_tune": cpu_share * 0.10,
            "est_gain_30pct_tune": cpu_share * 0.30,
            "est_gain_50pct_tune": cpu_share * 0.50,
        }

    # Extra actionable insights
    risk_flags = []
    if per_exec["elapsed_per_exec"] > 0 and per_exec["cpu_per_exec"] > 0:
        ratio = per_exec["elapsed_per_exec"] / per_exec["cpu_per_exec"] if per_exec["cpu_per_exec"] else 0
        if ratio > 2.0:
            risk_flags.append("Elapsed much higher than CPU per exec: likely wait/latency bound.")
    if per_exec["buffer_per_exec"] > 100000:
        risk_flags.append("High buffer gets per exec: check index/selectivity and full scan behavior.")
    if per_exec["disk_per_exec"] > 10000:
        risk_flags.append("High disk reads per exec: review I/O path and access plan.")
    if plan_change_count > 1:
        risk_flags.append(f"Plan instability detected: {plan_change_count} plan hash values in selected range.")
    if not risk_flags:
        risk_flags.append("No immediate anti-pattern detected; continue monitoring with trend comparisons.")

    tuning_actions = []
    if wait_profile:
        top_wait = str(wait_profile[0].get("event") or "")
        tuning_actions.append(f"Investigate top wait event `{top_wait}` and correlate with blocking/storage/network indicators.")
    tuning_actions.append("Review SQL execution plan and compare against known good plan hash values.")
    tuning_actions.append("Validate stats freshness and skewed predicates for this SQL.")
    tuning_actions.append("Run before/after comparison around release or parameter changes.")

    # Peer SQL in same module (additional suggestion)
    peer_sql = []
    if module_name:
        peer_sql = list(
            SqlPerformanceMetric.objects.filter(
                module=module_name,
                timestamp__range=[start_time, end_time],
                agent_name__in=accessible_names,
            )
            .exclude(sql_id=sql_id)
            .values('sql_id')
            .annotate(total_cpu=Sum('cpu_time_delta'), total_elapsed=Sum('elapsed_time_delta'), samples=Count('id'))
            .order_by('-total_cpu')[:10]
        )

    trend = trend_rows_desc[:50]
    chart_data = {
        'timestamps': [local_label(m.timestamp) for m in reversed(trend)],
        'timestamps_iso': [m.timestamp.isoformat() for m in reversed(trend)],
        'snapshot_ids': [getattr(m, 'snapshot_id', None) for m in reversed(trend)],
        'elapsed': [m.elapsed_time_delta for m in reversed(trend)],
        'cpu': [m.cpu_time_delta for m in reversed(trend)],
        'buffer_gets': [m.buffer_gets_delta for m in reversed(trend)],
        'execs': [m.executions_delta for m in reversed(trend)],
    }

    context = {
        'sql_id': sql_id,
        'agent_name': agent_name,
        'hours': hours,
        'time_options': [1, 6, 24, 7*24],
        'plan_hash_value': plan_hash_value,
        'module_name': module_name,
        'schema_name': schema_name,
        'sql_text': sql_text,
        'stats': stats,
        'per_exec': per_exec,
        'wait_profile': wait_profile,
        'total_wait_sessions': total_wait_sessions,
        'plan_timeline': plan_timeline,
        'plan_change_count': plan_change_count,
        'regression': regression,
        'before_start_input': before_start_raw or "",
        'before_end_input': before_end_raw or "",
        'after_start_input': after_start_raw or "",
        'after_end_input': after_end_raw or "",
        'compare_error': compare_error,
        'compare_sql': compare_sql,
        'fix_impact': fix_impact,
        'risk_flags': risk_flags,
        'tuning_actions': tuning_actions,
        'peer_sql': peer_sql,
        'rows': sql_qs[:100],
        'chart_data': json.dumps(chart_data),
    }
    return render(request, 'sql_detail.html', context)


@login_required(login_url='login')
@role_required(["Admin", "Operator", "Viewer"])
def generate_rca_report(request, agent_name):
    deny = _deny_if_no_agent_access(request, agent_name)
    if deny is not None:
        return deny
    tz = timezone.get_current_timezone()
    default_end = timezone.now()
    default_start = default_end - timedelta(hours=6)

    start_raw = (request.GET.get("start") or "").strip()
    end_raw = (request.GET.get("end") or "").strip()
    hours = int(request.GET.get("hours", 6))
    error = ""

    def parse_user_dt(value):
        if not value:
            return None
        parsed = parse_datetime(value)
        if parsed is None:
            try:
                parsed = datetime.fromisoformat(value)
            except ValueError:
                return None
        if timezone.is_naive(parsed):
            return timezone.make_aware(parsed, tz)
        return parsed.astimezone(tz)

    start_time = parse_user_dt(start_raw)
    end_time = parse_user_dt(end_raw)

    if not start_time or not end_time:
        end_time = default_end
        start_time = end_time - timedelta(hours=max(1, hours))

    if end_time <= start_time:
        error = "End time must be greater than start time."
        end_time = default_end
        start_time = default_start

    max_window_days = 31
    if (end_time - start_time).total_seconds() > max_window_days * 86400:
        error = f"Selected time range is too large. Maximum allowed range is {max_window_days} days."
        end_time = default_end
        start_time = default_start

    metrics_qs = AgentMetric.objects.filter(
        agent_name=agent_name,
        timestamp__range=[start_time, end_time]
    ).order_by('-timestamp')
    metrics_timeline = list(
        AgentMetric.objects.filter(
            agent_name=agent_name,
            timestamp__range=[start_time, end_time]
        ).order_by('timestamp')[:5000]
    )

    sql_qs = SqlPerformanceMetric.objects.filter(
        agent_name=agent_name,
        timestamp__range=[start_time, end_time]
    )

    wait_qs = WaitSqlSample.objects.filter(
        agent_name=agent_name,
        timestamp__range=[start_time, end_time]
    )

    incidents_qs = Incident.objects.filter(
        agent__agent_name=agent_name,
        start_time__range=[start_time, end_time]
    )

    summary = metrics_qs.aggregate(
        samples=Count('id'),
        avg_db_cpu=Avg('db_cpu'),
        max_db_cpu=Max('db_cpu'),
        avg_host_cpu=Avg('host_cpu'),
        max_host_cpu=Max('host_cpu'),
        avg_memory=Avg('host_memory'),
        max_memory=Max('host_memory'),
        avg_sessions=Avg('active_sessions'),
        max_sessions=Max('active_sessions'),
    )

    peak_db_cpu = metrics_qs.order_by('-db_cpu').first()
    peak_host_cpu = metrics_qs.order_by('-host_cpu').first()
    peak_sessions = metrics_qs.order_by('-active_sessions').first()

    interval_seconds = 0.0
    if len(metrics_timeline) > 1:
        diffs = []
        for i in range(1, len(metrics_timeline)):
            d = (metrics_timeline[i].timestamp - metrics_timeline[i - 1].timestamp).total_seconds()
            if d > 0:
                diffs.append(d)
        if diffs:
            interval_seconds = sum(diffs) / len(diffs)

    chart_data = {
        "labels": [local_label(m.timestamp) for m in metrics_timeline],
        "timestamps_iso": [m.timestamp.isoformat() for m in metrics_timeline],
        "metric_ids": [m.id for m in metrics_timeline],
        "db_cpu": [float(m.db_cpu or 0) for m in metrics_timeline],
        "host_cpu": [float(m.host_cpu or 0) for m in metrics_timeline],
        "host_memory": [float(m.host_memory or 0) for m in metrics_timeline],
        "sessions": [int(m.active_sessions or 0) for m in metrics_timeline],
        "reads_m": [float(m.logical_reads or 0) / 1000000.0 for m in metrics_timeline],
    }
    db_vals = [float(m.db_cpu or 0) for m in metrics_timeline]
    host_vals = [float(m.host_cpu or 0) for m in metrics_timeline]
    mem_vals = [float(m.host_memory or 0) for m in metrics_timeline]
    sess_vals = [float(m.active_sessions or 0) for m in metrics_timeline]

    def percentile(vals, p):
        if not vals:
            return 0.0
        arr = sorted(vals)
        if len(arr) == 1:
            return float(arr[0])
        idx = (len(arr) - 1) * (p / 100.0)
        lo = int(idx)
        hi = min(lo + 1, len(arr) - 1)
        frac = idx - lo
        return float(arr[lo] + (arr[hi] - arr[lo]) * frac)

    distribution = {
        "db_cpu_p50": percentile(db_vals, 50),
        "db_cpu_p95": percentile(db_vals, 95),
        "host_cpu_p50": percentile(host_vals, 50),
        "host_cpu_p95": percentile(host_vals, 95),
        "memory_p50": percentile(mem_vals, 50),
        "memory_p95": percentile(mem_vals, 95),
        "sessions_p50": percentile(sess_vals, 50),
        "sessions_p95": percentile(sess_vals, 95),
    }

    top_sql_cpu = list(sql_qs.values('sql_id', 'parsing_schema_name', 'module').annotate(
        total_cpu=Sum('cpu_time_delta'),
        total_elapsed=Sum('elapsed_time_delta'),
        total_buffer_gets=Sum('buffer_gets_delta'),
        total_disk_reads=Sum('disk_reads_delta'),
        samples=Count('id')
    ).order_by('-total_cpu')[:15])

    total_sql_cpu = sum(int(x.get('total_cpu') or 0) for x in top_sql_cpu)
    for row in top_sql_cpu:
        cpu_val = int(row.get('total_cpu') or 0)
        row['cpu_pct'] = (cpu_val / total_sql_cpu * 100.0) if total_sql_cpu else 0.0

    top_wait_events = list(wait_qs.values('event', 'wait_class').annotate(
        total_sessions=Sum('session_count'),
        unique_sql=Count('sql_id', distinct=True)
    ).order_by('-total_sessions')[:15])

    event_sql_map = []
    for ev in top_wait_events[:6]:
        ev_name = ev.get('event')
        sql_map = list(wait_qs.filter(event=ev_name).values('sql_id').annotate(
            total_sessions=Sum('session_count')
        ).order_by('-total_sessions')[:5])
        event_sql_map.append({
            "event": ev_name,
            "wait_class": ev.get('wait_class') or "-",
            "total_sessions": int(ev.get('total_sessions') or 0),
            "sql_ids": sql_map,
        })

    top_modules = list(sql_qs.values('module').annotate(
        total_cpu=Sum('cpu_time_delta'),
        total_elapsed=Sum('elapsed_time_delta'),
        samples=Count('id')
    ).order_by('-total_cpu')[:10])
    for m in top_modules:
        m['module'] = m.get('module') or "(unknown)"

    top_schemas = list(sql_qs.values('parsing_schema_name').annotate(
        total_cpu=Sum('cpu_time_delta'),
        total_elapsed=Sum('elapsed_time_delta'),
        samples=Count('id')
    ).order_by('-total_cpu')[:10])
    for s in top_schemas:
        s['parsing_schema_name'] = s.get('parsing_schema_name') or "(unknown)"

    incident_summary = {
        "critical": incidents_qs.filter(severity="Critical").count(),
        "warning": incidents_qs.filter(severity="Warning").count(),
        "info": incidents_qs.filter(severity="Info").count(),
        "total": incidents_qs.count(),
    }
    incident_rows = list(incidents_qs.order_by('-start_time')[:30])
    for inc in incident_rows:
        end_at = inc.end_time or end_time
        if end_at < inc.start_time:
            end_at = inc.start_time
        inc.duration_seconds = int((end_at - inc.start_time).total_seconds())

    def spike_score(m):
        return (
            max(float(m.db_cpu or 0) - 70.0, 0.0) * 2.0 +
            max(float(m.host_cpu or 0) - 70.0, 0.0) * 1.7 +
            max(float(m.host_memory or 0) - 70.0, 0.0) * 1.0 +
            max(float(m.active_sessions or 0) - 100.0, 0.0) * 0.25
        )

    spike_candidates = []
    for m in metrics_timeline:
        sc = spike_score(m)
        if sc <= 0:
            continue
        spike_candidates.append((sc, m))
    spike_candidates.sort(key=lambda x: x[0], reverse=True)

    spike_events = []
    for score, m in spike_candidates[:12]:
        top_sql = SqlPerformanceMetric.objects.filter(snapshot=m).order_by('-cpu_time_delta', '-elapsed_time_delta').first()
        top_wait = WaitSqlSample.objects.filter(snapshot=m).values('event').annotate(
            total_sessions=Sum('session_count')
        ).order_by('-total_sessions').first()

        cause_parts = []
        if float(m.db_cpu or 0) > 90:
            cause_parts.append("DB CPU saturation")
        elif float(m.db_cpu or 0) > 70:
            cause_parts.append("DB CPU pressure")
        if float(m.host_cpu or 0) > 90:
            cause_parts.append("Host CPU saturation")
        elif float(m.host_cpu or 0) > 70:
            cause_parts.append("Host CPU pressure")
        if int(m.active_sessions or 0) > 200:
            cause_parts.append("Session storm")
        elif int(m.active_sessions or 0) > 100:
            cause_parts.append("High concurrency")
        if float(m.host_memory or 0) > 85:
            cause_parts.append("Memory pressure")
        if not cause_parts:
            cause_parts.append("Multi-factor transient spike")

        spike_events.append({
            "metric_id": m.id,
            "timestamp": m.timestamp,
            "score": round(score, 2),
            "db_cpu": float(m.db_cpu or 0),
            "host_cpu": float(m.host_cpu or 0),
            "host_memory": float(m.host_memory or 0),
            "active_sessions": int(m.active_sessions or 0),
            "logical_reads": int(m.logical_reads or 0),
            "top_sql_id": getattr(top_sql, "sql_id", ""),
            "top_sql_cpu_delta": int(getattr(top_sql, "cpu_time_delta", 0) or 0),
            "top_wait_event": (top_wait or {}).get("event", ""),
            "top_wait_sessions": int((top_wait or {}).get("total_sessions") or 0),
            "cause_hint": ", ".join(cause_parts),
        })

    cause_summary = {
        "db_cpu_pressure": 0,
        "host_cpu_pressure": 0,
        "session_pressure": 0,
        "memory_pressure": 0,
    }
    for s in spike_events:
        hint = str(s.get("cause_hint") or "").lower()
        if "db cpu" in hint:
            cause_summary["db_cpu_pressure"] += 1
        if "host cpu" in hint:
            cause_summary["host_cpu_pressure"] += 1
        if "session" in hint or "concurrency" in hint:
            cause_summary["session_pressure"] += 1
        if "memory" in hint:
            cause_summary["memory_pressure"] += 1

    hourly_map = defaultdict(lambda: {
        "db_cpu": [],
        "host_cpu": [],
        "memory": [],
        "sessions": [],
    })
    for m in metrics_timeline:
        k = m.timestamp.replace(minute=0, second=0, microsecond=0)
        hourly_map[k]["db_cpu"].append(float(m.db_cpu or 0))
        hourly_map[k]["host_cpu"].append(float(m.host_cpu or 0))
        hourly_map[k]["memory"].append(float(m.host_memory or 0))
        hourly_map[k]["sessions"].append(int(m.active_sessions or 0))
    hourly_rows = []
    for hour_key in sorted(hourly_map.keys()):
        row = hourly_map[hour_key]
        hourly_rows.append({
            "hour": hour_key,
            "samples": len(row["db_cpu"]),
            "avg_db_cpu": (sum(row["db_cpu"]) / len(row["db_cpu"])) if row["db_cpu"] else 0,
            "max_db_cpu": max(row["db_cpu"]) if row["db_cpu"] else 0,
            "avg_host_cpu": (sum(row["host_cpu"]) / len(row["host_cpu"])) if row["host_cpu"] else 0,
            "max_host_cpu": max(row["host_cpu"]) if row["host_cpu"] else 0,
            "avg_memory": (sum(row["memory"]) / len(row["memory"])) if row["memory"] else 0,
            "max_memory": max(row["memory"]) if row["memory"] else 0,
            "avg_sessions": (sum(row["sessions"]) / len(row["sessions"])) if row["sessions"] else 0,
            "max_sessions": max(row["sessions"]) if row["sessions"] else 0,
        })

    def peak_correlation(metric_obj, metric_label):
        if not metric_obj:
            return None
        top_sql = SqlPerformanceMetric.objects.filter(snapshot=metric_obj).order_by('-cpu_time_delta', '-elapsed_time_delta').first()
        top_wait = WaitSqlSample.objects.filter(snapshot=metric_obj).values('event').annotate(
            total_sessions=Sum('session_count')
        ).order_by('-total_sessions').first()
        near_incidents = incidents_qs.filter(
            start_time__range=[metric_obj.timestamp - timedelta(minutes=5), metric_obj.timestamp + timedelta(minutes=5)]
        ).count()
        return {
            "label": metric_label,
            "timestamp": metric_obj.timestamp,
            "metric_id": metric_obj.id,
            "top_sql_id": getattr(top_sql, "sql_id", ""),
            "top_sql_cpu_delta": int(getattr(top_sql, "cpu_time_delta", 0) or 0),
            "top_wait_event": (top_wait or {}).get("event", ""),
            "top_wait_sessions": int((top_wait or {}).get("total_sessions") or 0),
            "near_incidents": near_incidents,
        }

    peak_correlations = [
        x for x in [
            peak_correlation(peak_db_cpu, "DB CPU Peak"),
            peak_correlation(peak_host_cpu, "Host CPU Peak"),
            peak_correlation(peak_sessions, "Sessions Peak"),
        ] if x is not None
    ]

    threshold_counts = {
        "db_cpu_critical": metrics_qs.filter(db_cpu__gt=90).count(),
        "db_cpu_warning": metrics_qs.filter(db_cpu__gt=70).count(),
        "host_cpu_critical": metrics_qs.filter(host_cpu__gt=90).count(),
        "host_cpu_warning": metrics_qs.filter(host_cpu__gt=70).count(),
        "mem_critical": metrics_qs.filter(host_memory__gt=85).count(),
        "mem_warning": metrics_qs.filter(host_memory__gt=70).count(),
        "sessions_critical": metrics_qs.filter(active_sessions__gt=200).count(),
        "sessions_warning": metrics_qs.filter(active_sessions__gt=100).count(),
    }

    findings = []
    recommendations = []

    if summary.get('max_db_cpu') and summary['max_db_cpu'] > 90:
        findings.append(f"DB CPU peaked at {summary['max_db_cpu']:.1f}% in the selected period.")
    if summary.get('max_host_cpu') and summary['max_host_cpu'] > 90:
        findings.append(f"Host CPU peaked at {summary['max_host_cpu']:.1f}% in the selected period.")
    if summary.get('max_sessions') and summary['max_sessions'] > 200:
        findings.append(f"Active sessions peaked at {int(summary['max_sessions'])}, indicating concurrency pressure.")

    if top_sql_cpu:
        top = top_sql_cpu[0]
        findings.append(
            f"Top SQL {top.get('sql_id')} contributed {top.get('cpu_pct', 0):.1f}% of SQL CPU delta."
        )

    if top_wait_events:
        top_wait = top_wait_events[0]
        findings.append(
            f"Dominant wait event: {top_wait.get('event')} ({int(top_wait.get('total_sessions') or 0)} sessions)."
        )
    if peak_db_cpu:
        findings.append(f"Peak DB CPU occurred at {local_label(peak_db_cpu.timestamp, '%Y-%m-%d %H:%M:%S')}.")
    if peak_host_cpu:
        findings.append(f"Peak Host CPU occurred at {local_label(peak_host_cpu.timestamp, '%Y-%m-%d %H:%M:%S')}.")
    if peak_sessions:
        findings.append(f"Peak session count occurred at {local_label(peak_sessions.timestamp, '%Y-%m-%d %H:%M:%S')}.")

    if not findings:
        findings.append("No strong anomaly signal detected in the selected period. Use a peak window for stronger RCA.")
    else:
        if spike_events:
            findings.append(
                f"Detected {len(spike_events)} notable spike snapshot(s); top spike at {local_label(spike_events[0]['timestamp'], '%Y-%m-%d %H:%M:%S')} with score {spike_events[0]['score']}."
            )

    if top_sql_cpu:
        recommendations.append("Start tuning with top 3 SQL IDs by CPU contribution and validate execution plans.")
    if top_wait_events:
        recommendations.append("Correlate dominant wait events with blocking sessions and application modules.")
    if threshold_counts["host_cpu_critical"] > 0:
        recommendations.append("Review host-level process consumers and compute headroom during peak windows.")
    if threshold_counts["sessions_critical"] > 0:
        recommendations.append("Apply connection throttling and stagger high-concurrency jobs.")
    if incident_summary["critical"] > 0:
        recommendations.append("Address critical incidents first and validate fix impact in subsequent snapshots.")

    if not recommendations:
        recommendations.append("Keep baseline monitoring and generate weekly RCA reports for trend tracking.")

    if incident_summary["critical"] > 0 or threshold_counts["db_cpu_critical"] > 0:
        severity = "Critical"
    elif incident_summary["warning"] > 0 or threshold_counts["db_cpu_warning"] > 0:
        severity = "Warning"
    else:
        severity = "Info"

    report_obj = None
    agent_obj = Agent.objects.filter(agent_name=agent_name).first()
    if agent_obj:
        summary_text = (
            f"RCA window {local_label(start_time, '%Y-%m-%d %H:%M:%S')} to {local_label(end_time, '%Y-%m-%d %H:%M:%S')} | "
            f"Severity: {severity} | "
            f"Max DB CPU: {float(summary.get('max_db_cpu') or 0):.1f}% | "
            f"Max Host CPU: {float(summary.get('max_host_cpu') or 0):.1f}% | "
            f"Max Sessions: {int(summary.get('max_sessions') or 0)}"
        )
        facts_payload = {
            "summary": summary,
            "distribution": distribution,
            "cause_summary": cause_summary,
            "threshold_counts": threshold_counts,
            "incident_summary": incident_summary,
            "peak_correlations": peak_correlations,
            "hourly_rows": hourly_rows,
            "spike_events": spike_events[:20],
        }
        report_obj, _ = RCAReport.objects.update_or_create(
            agent=agent_obj,
            window_start=start_time,
            window_end=end_time,
            defaults={
                "overall_severity": severity,
                "summary_text": summary_text,
                "findings": make_json_safe(findings),
                "recommendations": make_json_safe(recommendations),
                "facts": make_json_safe(facts_payload),
                "chart_payload": make_json_safe(chart_data),
                "top_sql_ids": [x.get("sql_id") for x in top_sql_cpu if x.get("sql_id")],
                "top_wait_events": [x.get("event") for x in top_wait_events if x.get("event")],
            },
        )

    context = {
        "agent_name": agent_name,
        "start_time": start_time,
        "end_time": end_time,
        "start_input": start_time.astimezone(tz).strftime("%Y-%m-%dT%H:%M"),
        "end_input": end_time.astimezone(tz).strftime("%Y-%m-%dT%H:%M"),
        "hours": hours,
        "error": error,
        "summary": summary,
        "peak_db_cpu": peak_db_cpu,
        "peak_host_cpu": peak_host_cpu,
        "peak_sessions": peak_sessions,
        "first_sample_time": metrics_timeline[0].timestamp if metrics_timeline else None,
        "last_sample_time": metrics_timeline[-1].timestamp if metrics_timeline else None,
        "avg_sample_interval_seconds": interval_seconds,
        "window_duration_seconds": int((end_time - start_time).total_seconds()),
        "window_duration_hms": format_seconds(int((end_time - start_time).total_seconds())),
        "chart_data": json.dumps(chart_data),
        "spike_events": spike_events,
        "cause_summary": cause_summary,
        "distribution": distribution,
        "hourly_rows": hourly_rows,
        "top_modules": top_modules,
        "top_schemas": top_schemas,
        "peak_correlations": peak_correlations,
        "top_sql_cpu": top_sql_cpu,
        "top_wait_events": top_wait_events,
        "event_sql_map": event_sql_map,
        "incident_summary": incident_summary,
        "incident_rows": incident_rows,
        "threshold_counts": threshold_counts,
        "findings": findings,
        "recommendations": recommendations,
        "overall_severity": severity,
        "generated_at": timezone.now(),
        "saved_report_id": getattr(report_obj, "id", None),
    }
    return render(request, "rca_report.html", context)


@login_required(login_url='login')
def logout_view(request):
    logout(request)
    return redirect('login')


@login_required(login_url='login')
@role_required(["Admin", "Operator", "Viewer"])
def notifications_view(request):
    accessible_names = _accessible_agent_names_for_user(request.user)
    rows = WebNotification.objects.select_related("agent").filter(agent__agent_name__in=accessible_names)[:200]
    context = {"rows": rows}
    return render(request, "notifications.html", context)


@login_required(login_url='login')
@role_required(["Admin", "Operator", "Viewer"])
def export_agent_csv(request, agent_name):
    deny = _deny_if_no_agent_access(request, agent_name)
    if deny is not None:
        return deny
    hours = int(request.GET.get("hours", 24))
    start_time, end_time = get_time_range(hours)
    rows = AgentMetric.objects.filter(agent_name=agent_name, timestamp__range=[start_time, end_time]).order_by("-timestamp")[:5000]

    response = HttpResponse(content_type="text/csv")
    response["Content-Disposition"] = f'attachment; filename="{agent_name}_metrics.csv"'
    writer = csv.writer(response)
    writer.writerow(["timestamp", "db_cpu", "host_cpu", "host_memory", "active_sessions", "logical_reads"])
    for r in rows:
        writer.writerow([r.timestamp.isoformat(), r.db_cpu, r.host_cpu, r.host_memory, r.active_sessions, r.logical_reads])
    return response


@login_required(login_url='login')
@role_required(["Admin", "Operator", "Viewer"])
def export_agent_pdf(request, agent_name):
    deny = _deny_if_no_agent_access(request, agent_name)
    if deny is not None:
        return deny
    latest = OracleDbSnapshot.objects.filter(agent_name=agent_name).order_by("-timestamp").first()
    buffer = BytesIO()
    p = canvas.Canvas(buffer, pagesize=letter)
    y = 760
    p.setFont("Helvetica-Bold", 14)
    p.drawString(40, y, f"ActMon Agent Report: {agent_name}")
    y -= 24
    p.setFont("Helvetica", 10)
    if latest:
        overview = latest.db_overview or {}
        resource = latest.resource_utilization or {}
        session = latest.session_activity or {}
        lines = [
            f"Snapshot Time: {latest.timestamp.isoformat()}",
            f"Database: {overview.get('database_name', '-')}, Instance: {overview.get('instance_name', '-')}",
            f"Role/Open Mode: {overview.get('database_role', '-')}/{overview.get('open_mode', '-')}",
            f"Host CPU %: {resource.get('host_cpu_usage_pct', 0)}",
            f"DB CPU/sec: {resource.get('db_cpu_per_sec', 0)}",
            f"Active Sessions: {session.get('active_sessions', 0)}",
            f"Health Score: {latest.health_score}",
        ]
    else:
        lines = ["No snapshot data available."]
    for line in lines:
        p.drawString(40, y, line)
        y -= 16
    p.showPage()
    p.save()
    buffer.seek(0)
    response = HttpResponse(buffer.getvalue(), content_type="application/pdf")
    response["Content-Disposition"] = f'attachment; filename="{agent_name}_report.pdf"'
    return response

from .models import MongoConnection, PostgresConnection, ClickhouseConnection, MySQLConnection, OracleConnection

@login_required
def mongo_dashboard(request):
    import urllib.parse
    from pymongo import MongoClient
    
    if request.method == 'POST':
        name = request.POST.get('name', '').strip()
        protocol = request.POST.get('protocol', 'mongodb://')
        host = request.POST.get('host', '127.0.0.1').strip()
        port = request.POST.get('port', '')
        database = request.POST.get('database', '').strip()
        username = request.POST.get('username', '').strip()
        password = request.POST.get('password', '')
        auth_source = request.POST.get('auth_source', '').strip()

        if not name or not host:
            return render(
                request,
                'mongo_dashboard.html',
                {
                    'error': 'Connection Name and Host are required.',
                    'connections': MongoConnection.objects.all(),
                },
            )

        # Optional: trust that the user has already tested the connection on the client.
        try:
            MongoConnection.objects.create(
                name=name,
                protocol=protocol,
                host=host,
                port=int(port) if port else None,
                database=database,
                username=username,
                password=password,
                auth_source=auth_source,
            )
            from django.shortcuts import redirect

            return redirect('mongo_dashboard')
        except Exception as e:
            return render(
                request,
                'mongo_dashboard.html',
                {
                    'error': f'Failed to save connection: {str(e)}',
                    'connections': MongoConnection.objects.all(),
                },
            )

    connections = MongoConnection.objects.all()
    return render(request, 'mongo_dashboard.html', {'connections': connections})


@login_required
@require_http_methods(["POST"])
def mongo_test_connection(request):
    import urllib.parse
    from pymongo import MongoClient

    protocol = request.POST.get('protocol', 'mongodb://')
    host = request.POST.get('host', '127.0.0.1').strip()
    port = request.POST.get('port', '')
    database = request.POST.get('database', '').strip()
    username = request.POST.get('username', '').strip()
    password = request.POST.get('password', '')
    auth_source = request.POST.get('auth_source', '').strip()

    if not host:
        return JsonResponse({'ok': False, 'message': 'Host is required.'})

    try:
        timeout_ms = int(os.getenv("ACTMON_MONGO_SERVER_SELECTION_TIMEOUT_MS", "10000"))
        connect_timeout_ms = int(os.getenv("ACTMON_MONGO_CONNECT_TIMEOUT_MS", "10000"))
        socket_timeout_ms = int(os.getenv("ACTMON_MONGO_SOCKET_TIMEOUT_MS", "15000"))
        uri = protocol
        if username or password:
            user_enc = urllib.parse.quote_plus(username)
            pass_enc = urllib.parse.quote_plus(password) if password else ''
            uri += f"{user_enc}:{pass_enc}@"

        uri += host
        if port and protocol == 'mongodb://':
            uri += f":{port}"

        uri += "/"
        if database:
            uri += urllib.parse.quote_plus(database)

        params = []
        if auth_source:
            params.append(f"authSource={urllib.parse.quote_plus(auth_source)}")
        if protocol == 'mongodb+srv://':
            params.append("tls=true")
        if params:
            uri += "?" + "&".join(params)

        client = MongoClient(
            uri,
            serverSelectionTimeoutMS=timeout_ms,
            connectTimeoutMS=connect_timeout_ms,
            socketTimeoutMS=socket_timeout_ms,
            retryWrites=True,
        )
        client.admin.command('ping')
        return JsonResponse({'ok': True, 'message': 'MongoDB connection successful.'})
    except Exception as e:
        return JsonResponse({'ok': False, 'message': f'Connection failed: {str(e)}'})

@login_required
def mongo_connection_delete(request, connection_id):
    from django.shortcuts import redirect, get_object_or_404
    conn = get_object_or_404(MongoConnection, id=connection_id)
    if request.method == 'POST':
        conn.delete()
        return redirect('mongo_dashboard')
    return redirect('mongo_dashboard')

@login_required
def mongo_dashboard_detail(request, connection_id):
    import urllib.parse
    import pymongo
    from pymongo import MongoClient
    from django.shortcuts import get_object_or_404
    
    conn = get_object_or_404(MongoConnection, id=connection_id)
    
    context = {
        'error': '',
        'databases': [],
        'server_info': None,
        'connection': conn,
        'opcounters': None,
        'wiredtiger_cache': None,
        'query_executor_metrics': None,
        'extra_metrics': None,
        'long_running_ops': [],
        'blocking_ops': [],
        'health_summary': None,
        'connections_detail': None,
        'mem': None,
        'global_lock': None,
        'transactions': None,
        'network': None,
        'asserts': None,
        'repl_status': None,
        'wiredtiger_transaction': None,
        'extra_info': None,
        'db_stats': None,
        'collection_hotspots': [],
        'derived_kpis': None,
        'chart_data': '{}',
    }
    
    try:
        # Build URI
        uri = conn.protocol
        if conn.username or conn.password:
            user_enc = urllib.parse.quote_plus(conn.username)
            pass_enc = urllib.parse.quote_plus(conn.password) if conn.password else ''
            uri += f"{user_enc}:{pass_enc}@"
            
        uri += conn.host
        if conn.port and conn.protocol == 'mongodb://':
            uri += f":{conn.port}"
            
        uri += "/"
        if conn.database:
            uri += urllib.parse.quote_plus(conn.database)
            
        params = []
        if conn.auth_source:
            params.append(f"authSource={urllib.parse.quote_plus(conn.auth_source)}")
            
        if params:
            uri += "?" + "&".join(params)

        timeout_ms = int(os.getenv("ACTMON_MONGO_SERVER_SELECTION_TIMEOUT_MS", "10000"))
        connect_timeout_ms = int(os.getenv("ACTMON_MONGO_CONNECT_TIMEOUT_MS", "10000"))
        socket_timeout_ms = int(os.getenv("ACTMON_MONGO_SOCKET_TIMEOUT_MS", "15000"))
        if conn.protocol == 'mongodb+srv://' and "tls=" not in uri.lower():
            uri += ("&" if "?" in uri else "?") + "tls=true"
        client = MongoClient(
            uri,
            serverSelectionTimeoutMS=timeout_ms,
            connectTimeoutMS=connect_timeout_ms,
            socketTimeoutMS=socket_timeout_ms,
            retryWrites=True,
        )
        server_info = client.server_info()
        
        # Server status for uptime, connections, storage engine
        server_status = {}
        try:
            admin = client.admin
            server_status = admin.command('serverStatus')
        except Exception:
            pass
        
        dbs_info = client.list_databases()
        db_list = []
        total_size_mb = 0
        total_collections = 0
        
        for db_meta in dbs_info:
            db_name = db_meta.get('name')
            db_size = db_meta.get('sizeOnDisk', 0)
            
            size_mb = db_size / (1024 * 1024)
            total_size_mb += size_mb
            
            db_obj = client[db_name]
            collections = db_obj.list_collection_names()
            total_collections += len(collections)
            
            db_list.append({
                'name': db_name,
                'size_mb': round(size_mb, 2),
                'collections_count': len(collections),
            })
        
        # Uptime in seconds -> human readable
        uptime_seconds = server_status.get('uptime')
        if uptime_seconds is not None:
            days, r = divmod(uptime_seconds, 86400)
            hours, r = divmod(r, 3600)
            mins, secs = divmod(r, 60)
            if days > 0:
                uptime_str = f"{int(days)}d {int(hours)}h {int(mins)}m"
            elif hours > 0:
                uptime_str = f"{int(hours)}h {int(mins)}m"
            else:
                uptime_str = f"{int(mins)}m {int(secs)}s"
        else:
            uptime_str = None
        
        conns = server_status.get('connections', {})
        storage_engine = (server_status.get('storageEngine') or {}).get('name')
        host_name = server_status.get('host')
        
        # Replication state (replica set only)
        replication_state = 'STANDALONE'
        try:
            repl_status_raw = admin.command('replSetGetStatus')
            if repl_status_raw:
                me = repl_status_raw.get('myState')  # 1=PRIMARY, 2=SECONDARY
                replication_state = 'PRIMARY' if me == 1 else 'SECONDARY' if me == 2 else str(me)
        except Exception:
            pass

        # Connection usage %
        conn_current = conns.get('current') or 0
        conn_available = conns.get('available') or 0
        conn_total = conn_current + conn_available
        connection_usage_pct = round(100 * conn_current / conn_total, 1) if conn_total else 0

        context['server_info'] = {
            'version': server_info.get('version', 'Unknown'),
            'os': server_info.get('buildEnvironment', {}).get('target_os', 'Unknown'),
            'arch': server_info.get('buildEnvironment', {}).get('target_arch', 'Unknown'),
            'uptime': uptime_str,
            'uptime_seconds': uptime_seconds,
            'connections_current': conns.get('current'),
            'connections_available': conns.get('available'),
            'storage_engine': storage_engine or 'Unknown',
            'host': host_name,
            'replication_state': replication_state,
            'connection_usage_pct': connection_usage_pct,
        }
        context['total_size_mb'] = round(total_size_mb, 2)
        context['total_size_gb'] = round(total_size_mb / 1024, 2)
        context['total_collections'] = total_collections
        context['databases'] = sorted(db_list, key=lambda x: x['name'])
        context['success_msg'] = "Connection successful!"

        # Health summary (for top cards)
        from datetime import datetime, timedelta
        last_restart = None
        if uptime_seconds is not None:
            try:
                last_restart = (datetime.utcnow() - timedelta(seconds=uptime_seconds)).strftime('%Y-%m-%d %H:%M UTC')
            except Exception:
                pass
        cache_usage_pct = None
        if context.get('wiredtiger_cache'):
            cache_usage_pct = context['wiredtiger_cache'].get('used_pct')
        context['health_summary'] = {
            'uptime': uptime_str,
            'last_restart': last_restart,
            'host_name': host_name,
            'version': server_info.get('version', 'Unknown'),
            'replication_state': replication_state,
            'connection_usage_pct': connection_usage_pct,
            'cache_usage_pct': cache_usage_pct,
        }

        # Connections & capacity
        context['connections_detail'] = {
            'current': conns.get('current'),
            'available': conns.get('available'),
            'totalCreated': conns.get('totalCreated'),
            'rejected': conns.get('rejected', 0),
            'connection_usage_pct': connection_usage_pct,
        }

        # Memory (serverStatus.mem)
        try:
            mem = server_status.get('mem')
            if mem:
                context['mem'] = {
                    'resident_mb': round((mem.get('resident') or 0) / (1024 * 1024), 2),
                    'virtual_mb': round((mem.get('virtual') or 0) / (1024 * 1024), 2),
                    'mapped_mb': round((mem.get('mapped') or 0) / (1024 * 1024), 2),
                }
        except Exception:
            pass

        # Global lock & concurrency
        try:
            gl = server_status.get('globalLock')
            if gl:
                ac = gl.get('activeClients', {}) or {}
                cq = gl.get('currentQueue', {}) or {}
                context['global_lock'] = {
                    'activeClients_readers': ac.get('readers'),
                    'activeClients_writers': ac.get('writers'),
                    'currentQueue_readers': cq.get('readers'),
                    'currentQueue_writers': cq.get('writers'),
                }
        except Exception:
            pass

        # Transactions
        try:
            txn = server_status.get('transactions')
            if txn:
                context['transactions'] = {
                    'currentActive': txn.get('currentActive'),
                    'currentInactive': txn.get('currentInactive'),
                    'totalCommitted': txn.get('totalCommitted'),
                    'totalAborted': txn.get('totalAborted'),
                }
        except Exception:
            pass

        # Network
        try:
            net = server_status.get('network')
            if net:
                context['network'] = {
                    'bytesIn': net.get('bytesIn'),
                    'bytesOut': net.get('bytesOut'),
                    'numRequests': net.get('numRequests'),
                }
        except Exception:
            pass

        # Assertions (errors)
        try:
            asserts = server_status.get('asserts')
            if asserts:
                context['asserts'] = {
                    'regular': asserts.get('regular'),
                    'warning': asserts.get('warning'),
                    'msg': asserts.get('msg'),
                    'user': asserts.get('user'),
                    'rollovers': asserts.get('rollovers'),
                }
        except Exception:
            pass

        # Replication health (replica sets)
        try:
            repl_raw = admin.command('replSetGetStatus')
            if repl_raw:
                members = []
                for m in repl_raw.get('members', []):
                    optime_ts = (m.get('optime') or {}).get('ts') if isinstance(m.get('optime'), dict) else None
                    optime_date = m.get('optimeDate')
                    try:
                        lag_sec = (datetime.utcnow() - optime_date.replace(tzinfo=None)).total_seconds() if optime_date else None
                    except (AttributeError, TypeError):
                        lag_sec = None
                    members.append({
                        'name': m.get('name'),
                        'stateStr': m.get('stateStr'),
                        'health': m.get('health'),
                        'optime': str(optime_ts) if optime_ts else m.get('optime'),
                        'syncSource': m.get('syncSourceHost'),
                        'lag_seconds': lag_sec,
                    })
                context['repl_status'] = {
                    'set': repl_raw.get('set'),
                    'myState': repl_raw.get('myState'),
                    'members': members,
                }
        except Exception:
            pass

        # WiredTiger transaction (storage I/O)
        try:
            wt_txn = (server_status.get('wiredTiger') or {}).get('transaction')
            if wt_txn:
                context['wiredtiger_transaction'] = {
                    'transaction_started': wt_txn.get('transaction started'),
                    'checkpoints': wt_txn.get('checkpoints'),
                    'log_syncs': wt_txn.get('log syncs'),
                }
        except Exception:
            pass

        # Page faults (extra_info)
        try:
            extra_info = server_status.get('extra_info')
            if extra_info is not None:
                context['extra_info'] = {'page_faults': extra_info.get('page_faults')}
        except Exception:
            pass

        # Database size & growth (dbStats per database)
        try:
            db_stats_list = []
            for db_meta in dbs_info:
                db_name = db_meta.get('name')
                if not db_name:
                    continue
                db_obj = client[db_name]
                try:
                    stats = db_obj.command('dbStats')
                    db_stats_list.append({
                        'name': db_name,
                        'dataSize': stats.get('dataSize', 0),
                        'storageSize': stats.get('storageSize', 0),
                        'indexSize': stats.get('indexSize', 0),
                        'collections': stats.get('collections'),
                        'objects': stats.get('objects'),
                        'avgObjSize': stats.get('avgObjSize'),
                    })
                except Exception:
                    pass
            if db_stats_list:
                context['db_stats'] = db_stats_list
        except Exception:
            pass

        # Collection hotspots (from currentOp, group by namespace)
        try:
            current_op_res = admin.command('currentOp', 1)
            inprog = current_op_res.get('inprog', [])
            ns_count = {}
            for op in inprog:
                ns = op.get('ns') or ''
                if ns:
                    ns_count[ns] = ns_count.get(ns, 0) + 1
            context['collection_hotspots'] = [
                {'namespace': ns, 'count': c} for ns, c in sorted(ns_count.items(), key=lambda x: -x[1])[:30]
            ]
        except Exception:
            pass

        # Derived KPIs
        try:
            opc = context.get('opcounters') or {}
            net = context.get('network') or {}
            qe = context.get('query_executor_metrics') or {}
            op_metrics = (server_status.get('metrics') or {}).get('operation') or {}
            total_ops = sum(opc.get(k, 0) or 0 for k in ('insert', 'query', 'update', 'delete', 'getmore', 'command'))
            total_queries = opc.get('query') or 0
            scanned = qe.get('scanned') or 0
            scanned_objs = qe.get('scannedObjects') or 0
            index_eff = round(100 * (1 - scanned_objs / scanned), 1) if scanned and scanned_objs is not None else None
            context['derived_kpis'] = {
                'total_ops_since_startup': total_ops,
                'total_requests_since_startup': net.get('numRequests'),
                'connection_saturation_pct': connection_usage_pct,
                'cache_pressure_pct': cache_usage_pct,
                'index_efficiency_pct': index_eff,
                'write_conflicts': op_metrics.get('writeConflicts'),
                'replication_lag_seconds': context.get('repl_status') and next(
                    (m.get('lag_seconds') for m in context['repl_status'].get('members', []) if m.get('lag_seconds') is not None), None),
            }
        except Exception:
            pass

        # Opcounters
        try:
            context['opcounters'] = server_status.get('opcounters') or server_status.get('opcountersRepl')
        except Exception:
            pass

        # WiredTiger cache (cache and archival pressure)
        try:
            def _to_int(v, default=0):
                if v is None:
                    return default
                if isinstance(v, int):
                    return v
                if isinstance(v, str):
                    return int(v.replace(',', '')) if v.replace(',', '').isdigit() else default
                return default

            wt_cache = (server_status.get('wiredTiger') or {}).get('cache')
            if wt_cache:
                cache_bytes = _to_int(wt_cache.get('bytes currently in the cache'), 0)
                max_bytes = _to_int(wt_cache.get('maximum bytes configured'), 1)
                dirty_bytes = _to_int(wt_cache.get('dirty bytes'), 0)
                used_pct = round(100 * cache_bytes / max_bytes, 1) if max_bytes else 0
                dirty_pct = round(100 * dirty_bytes / max_bytes, 1) if max_bytes else 0
                pages_read = _to_int(wt_cache.get('pages read into cache'), 0)
                pages_written = _to_int(wt_cache.get('pages written from cache'), 0)
                context['wiredtiger_cache'] = {
                    'cache_bytes': cache_bytes,
                    'max_bytes': max_bytes,
                    'cache_mb': round(cache_bytes / (1024 * 1024), 2),
                    'max_mb': round(max_bytes / (1024 * 1024), 2),
                    'used_pct': used_pct,
                    'dirty_bytes': dirty_bytes,
                    'dirty_pct': dirty_pct,
                    'pages_read': pages_read,
                    'pages_written': pages_written,
                }
                if context.get('health_summary'):
                    context['health_summary']['cache_usage_pct'] = used_pct
        except Exception:
            pass

        # Index / query executor metrics
        try:
            qe = (server_status.get('metrics') or {}).get('queryExecutor') or {}
            if not qe and server_status.get('indexCounters'):
                qe = server_status.get('indexCounters', {})
            context['query_executor_metrics'] = qe
        except Exception:
            pass

        # Extra metrics (documents, cursor, writeConflicts)
        try:
            metrics = server_status.get('metrics', {})
            extra = {}
            if metrics.get('document'):
                extra['document'] = metrics['document']
            if metrics.get('operation'):
                extra['operation'] = metrics['operation']
            if metrics.get('cursor'):
                extra['cursor'] = metrics['cursor']
            if extra:
                context['extra_metrics'] = extra
        except Exception:
            pass

        # Long-running and blocking operations (currentOp)
        try:
            import json
            current_op_res = admin.command('currentOp', 1)
            inprog = current_op_res.get('inprog', [])
            long_running = []
            blocking = []
            for op in inprog:
                secs = op.get('secs_running') or 0
                cmd_raw = op.get('command') or ''
                cmd_str = json.dumps(cmd_raw)[:200] if isinstance(cmd_raw, dict) else str(cmd_raw)[:200]
                if secs >= 1:
                    long_running.append({
                        'opid': op.get('opid') or op.get('op'),
                        'ns': op.get('ns', ''),
                        'secs_running': secs,
                        'op': op.get('op', ''),
                        'command': cmd_str,
                    })
                if op.get('waitingForLock'):
                    blocking.append({
                        'opid': op.get('opid') or op.get('op'),
                        'ns': op.get('ns', ''),
                        'secs_running': op.get('secs_running'),
                        'op': op.get('op', ''),
                        'command': cmd_str,
                    })
            context['long_running_ops'] = long_running[:50]
            context['blocking_ops'] = blocking[:50]
        except Exception:
            pass

        # Chart-ready JSON for dashboard UI
        try:
            import json
            hs = context.get('health_summary') or {}
            opc = context.get('opcounters') or {}
            mem = context.get('mem') or {}
            net = context.get('network') or {}
            wt = context.get('wiredtiger_cache') or {}
            dbs = context.get('databases') or []
            hotspots = context.get('collection_hotspots') or []
            chart_dict = {
                'connection_pct': hs.get('connection_usage_pct') if hs.get('connection_usage_pct') is not None else None,
                'cache_pct': hs.get('cache_usage_pct') if hs.get('cache_usage_pct') is not None else None,
                'opcounters': {
                    'labels': ['insert', 'query', 'update', 'delete', 'getmore', 'command'],
                    'values': [
                        opc.get('insert') or 0,
                        opc.get('query') or 0,
                        opc.get('update') or 0,
                        opc.get('delete') or 0,
                        opc.get('getmore') or 0,
                        opc.get('command') or 0,
                    ],
                },
                'memory': {
                    'labels': ['resident (MB)', 'virtual (MB)', 'mapped (MB)'],
                    'values': [mem.get('resident_mb') or 0, mem.get('virtual_mb') or 0, mem.get('mapped_mb') or 0],
                },
                'network': {
                    'labels': ['bytesIn', 'bytesOut'],
                    'values': [net.get('bytesIn') or 0, net.get('bytesOut') or 0],
                },
                'wiredtiger': {
                    'used_pct': wt.get('used_pct'),
                    'pages_read': wt.get('pages_read') or 0,
                    'pages_written': wt.get('pages_written') or 0,
                },
                'db_sizes': [{'name': db.get('name', ''), 'size_mb': db.get('size_mb', 0)} for db in dbs],
                'hotspots': [{'namespace': h.get('namespace', '')[:40], 'count': h.get('count', 0)} for h in hotspots[:15]],
            }
            context['chart_data'] = json.dumps(chart_dict)
        except Exception:
            pass

    except Exception as e:
        context['error'] = f'Error connecting to MongoDB: {str(e)}'
        
    return render(request, 'mongo_dashboard_detail.html', context)


@login_required
def mongo_database_collections(request, connection_id, database_name):
    import urllib.parse
    from pymongo import MongoClient
    from django.shortcuts import get_object_or_404

    conn = get_object_or_404(MongoConnection, id=connection_id)
    context = {
        'connection': conn,
        'database_name': database_name,
        'collections': [],
        'error': '',
    }

    try:
        uri = conn.protocol
        if conn.username or conn.password:
            user_enc = urllib.parse.quote_plus(conn.username)
            pass_enc = urllib.parse.quote_plus(conn.password) if conn.password else ''
            uri += f"{user_enc}:{pass_enc}@"
        uri += conn.host
        if conn.port and conn.protocol == 'mongodb://':
            uri += f":{conn.port}"
        uri += "/"
        if conn.database:
            uri += urllib.parse.quote_plus(conn.database)
        params = []
        if conn.auth_source:
            params.append(f"authSource={urllib.parse.quote_plus(conn.auth_source)}")
        if params:
            uri += "?" + "&".join(params)

        timeout_ms = int(os.getenv("ACTMON_MONGO_SERVER_SELECTION_TIMEOUT_MS", "10000"))
        connect_timeout_ms = int(os.getenv("ACTMON_MONGO_CONNECT_TIMEOUT_MS", "10000"))
        socket_timeout_ms = int(os.getenv("ACTMON_MONGO_SOCKET_TIMEOUT_MS", "15000"))
        if conn.protocol == 'mongodb+srv://' and "tls=" not in uri.lower():
            uri += ("&" if "?" in uri else "?") + "tls=true"
        client = MongoClient(
            uri,
            serverSelectionTimeoutMS=timeout_ms,
            connectTimeoutMS=connect_timeout_ms,
            socketTimeoutMS=socket_timeout_ms,
            retryWrites=True,
        )
        db = client[database_name]
        coll_names = db.list_collection_names()
        collections = []
        for cname in sorted(coll_names):
            coll = db[cname]
            try:
                doc_count = coll.estimated_document_count()
            except Exception:
                doc_count = None
            stats = None
            try:
                stats = db.command('collStats', cname)
            except Exception:
                pass
            size_mb = (stats.get('size', 0) / (1024 * 1024)) if stats else None
            index_count = None
            try:
                index_count = len(coll.index_information())
            except Exception:
                pass
            collections.append({
                'name': cname,
                'doc_count': doc_count,
                'size_mb': round(size_mb, 2) if size_mb is not None else None,
                'index_count': index_count,
            })
        context['collections'] = collections
    except Exception as e:
        context['error'] = str(e)

    return render(request, 'mongo_database_collections.html', context)


@login_required
def postgres_dashboard(request):
    from django.shortcuts import redirect
    if request.method == 'POST':
        name = request.POST.get('name', '').strip()
        host = request.POST.get('host', '').strip()
        port = request.POST.get('port', '5432')
        database = request.POST.get('database', '').strip() or 'postgres'
        username = request.POST.get('username', '').strip()
        password = request.POST.get('password', '')
        sslmode = request.POST.get('sslmode', '').strip()
        if not name or not host:
            return render(request, 'postgres_dashboard.html', {
                'error': 'Connection Name and Host are required.',
                'connections': PostgresConnection.objects.all()
            })
        try:
            PostgresConnection.objects.create(
                name=name,
                host=host,
                port=int(port) if port else 5432,
                database=database,
                username=username,
                password=password,
                sslmode=sslmode
            )
            return redirect('postgres_dashboard')
        except Exception as e:
            return render(request, 'postgres_dashboard.html', {
                'error': f'Failed to save connection: {str(e)}',
                'connections': PostgresConnection.objects.all()
            })
    connections = PostgresConnection.objects.all()
    return render(request, 'postgres_dashboard.html', {'connections': connections})


@login_required
@require_http_methods(["POST"])
def postgres_test_connection(request):
    host = request.POST.get('host', '').strip()
    port = request.POST.get('port', '5432')
    database = request.POST.get('database', '').strip() or 'postgres'
    username = request.POST.get('username', '').strip()
    password = request.POST.get('password', '')
    sslmode = request.POST.get('sslmode', '').strip()

    if not host:
        return JsonResponse({'ok': False, 'message': 'Host is required.'})

    try:
        import psycopg2

        conn_params = {
            'host': host,
            'port': int(port) if port else 5432,
            'dbname': database,
        }
        if username:
            conn_params['user'] = username
        if password:
            conn_params['password'] = password
        if sslmode:
            conn_params['sslmode'] = sslmode

        pg_conn = psycopg2.connect(**conn_params)
        pg_conn.close()
        return JsonResponse({'ok': True, 'message': 'Postgres connection successful.'})
    except Exception as e:
        return JsonResponse({'ok': False, 'message': f'Connection failed: {str(e)}'})


@login_required
def postgres_connection_delete(request, connection_id):
    from django.shortcuts import redirect, get_object_or_404
    conn = get_object_or_404(PostgresConnection, id=connection_id)
    if request.method == 'POST':
        conn.delete()
        return redirect('postgres_dashboard')
    return redirect('postgres_dashboard')


@login_required
def postgres_dashboard_detail(request, connection_id):
    import json
    from datetime import datetime, timedelta
    from django.shortcuts import get_object_or_404

    conn = get_object_or_404(PostgresConnection, id=connection_id)
    context = {
        'error': '',
        'connection': conn,
        'databases': [],
        'health_summary': None,
        'connections_detail': None,
        'activity': None,
        'activity_counts': None,
        'locks': [],
        'settings': None,
        'transaction_stats': None,
        'tuple_stats': None,
        'replication': None,
        'chart_data': '{}',
        'total_size_mb': 0,
        'total_size_gb': 0,
        'ops_kpis': {},
        'ops_status': {},
    }

    try:
        import psycopg2
        conn_params = {
            'host': conn.host,
            'port': conn.port or 5432,
            'dbname': conn.database or 'postgres',
            'connect_timeout': 5,
        }
        if conn.username:
            conn_params['user'] = conn.username
        if conn.password:
            conn_params['password'] = conn.password
        if conn.sslmode:
            conn_params['sslmode'] = conn.sslmode

        pg_conn = psycopg2.connect(**conn_params)
        pg_conn.set_session(readonly=True)
        cur = pg_conn.cursor()

        # Version and uptime
        try:
            cur.execute("SELECT version();")
            version_str = cur.fetchone()[0]
            context['version'] = version_str.split(',')[0] if version_str else 'NA'
        except Exception:
            context['version'] = 'NA'

        try:
            cur.execute("SELECT pg_postmaster_start_time();")
            row = cur.fetchone()
            start_time = row[0] if row else None
            if start_time and hasattr(start_time, 'timestamp'):
                from datetime import timezone
                start_ts = start_time.timestamp() if getattr(start_time, 'tzinfo', None) else (start_time - datetime(1970, 1, 1)).total_seconds()
                uptime_seconds = datetime.now(timezone.utc).timestamp() - start_ts
                days, r = divmod(int(max(0, uptime_seconds)), 86400)
                hours, r = divmod(r, 3600)
                mins, secs = divmod(r, 60)
                context['uptime_str'] = f"{days}d {hours}h {mins}m" if days else f"{hours}h {mins}m"
                context['last_restart'] = start_time.strftime('%Y-%m-%d %H:%M UTC') if getattr(start_time, 'strftime', None) else str(start_time)
            elif start_time and hasattr(start_time, 'replace'):
                start_naive = start_time.replace(tzinfo=None) if getattr(start_time, 'tzinfo', None) else start_time
                uptime_seconds = (datetime.utcnow() - start_naive).total_seconds()
                days, r = divmod(int(max(0, uptime_seconds)), 86400)
                hours, r = divmod(r, 3600)
                mins, secs = divmod(r, 60)
                context['uptime_str'] = f"{days}d {hours}h {mins}m" if days else f"{hours}h {mins}m"
                context['last_restart'] = start_naive.strftime('%Y-%m-%d %H:%M UTC') if hasattr(start_naive, 'strftime') else str(start_naive)
            else:
                context['uptime_str'] = None
                context['last_restart'] = None
        except Exception:
            context['uptime_str'] = None
            context['last_restart'] = None

        # Connections
        try:
            cur.execute("SELECT count(*) FROM pg_stat_activity;")
            current_conn = cur.fetchone()[0] or 0
            cur.execute("SELECT current_setting('max_connections')::int;")
            max_conn = cur.fetchone()[0] or 100
            usage_pct = round(100 * current_conn / max_conn, 1) if max_conn else 0
            context['connections_detail'] = {
                'current': current_conn,
                'max': max_conn,
                'connection_usage_pct': usage_pct,
            }
        except Exception:
            context['connections_detail'] = None

        # Databases list with sizes
        try:
            cur.execute("""
                SELECT datname, pg_database_size(oid) AS size
                FROM pg_database
                WHERE datistemplate = false
                ORDER BY datname
            """)
            rows = cur.fetchall()
            db_list = []
            total_bytes = 0
            for r in rows:
                name = r[0]
                size_bytes = r[1] or 0
                total_bytes += size_bytes
                size_mb = round(size_bytes / (1024 * 1024), 2)
                db_list.append({'name': name, 'size_mb': size_mb})
            context['databases'] = db_list
            context['total_size_mb'] = round(total_bytes / (1024 * 1024), 2)
            context['total_size_gb'] = round(context['total_size_mb'] / 1024, 2)
        except Exception:
            pass

        # pg_stat_database (current db) for cache hit ratio and transaction/tuple stats
        try:
            cur.execute("""
                SELECT numbackends, xact_commit, xact_rollback, blks_read, blks_hit,
                       tup_returned, tup_fetched, tup_inserted, tup_updated, tup_deleted
                FROM pg_stat_database WHERE datname = current_database()
            """)
            row = cur.fetchone()
            if row:
                blks_read = row[3] or 0
                blks_hit = row[4] or 0
                total_blks = blks_hit + blks_read
                cache_hit_pct = round(100 * blks_hit / total_blks, 1) if total_blks else None
                context['cache_hit_pct'] = cache_hit_pct
                context['transaction_stats'] = {
                    'xact_commit': row[1],
                    'xact_rollback': row[2],
                }
                context['tuple_stats'] = {
                    'tup_returned': row[5],
                    'tup_fetched': row[6],
                    'tup_inserted': row[7],
                    'tup_updated': row[8],
                    'tup_deleted': row[9],
                }
            else:
                context['cache_hit_pct'] = None
                context['transaction_stats'] = None
                context['tuple_stats'] = None
        except Exception:
            context['cache_hit_pct'] = None
            context['transaction_stats'] = None
            context['tuple_stats'] = None

        # Activity counts and list
        try:
            cur.execute("""
                SELECT state, count(*) FROM pg_stat_activity GROUP BY state
            """)
            counts = {r[0] or 'null': r[1] for r in cur.fetchall()}
            context['activity_counts'] = counts
            cur.execute("""
                SELECT pid, usename, datname, state, left(query, 200) AS query, state_change
                FROM pg_stat_activity WHERE pid <> pg_backend_pid()
                ORDER BY state_change NULLS LAST
                LIMIT 50
            """)
            cols = [d[0] for d in cur.description]
            context['activity'] = [dict(zip(cols, row)) for row in cur.fetchall()]
        except Exception:
            context['activity'] = []
            context['activity_counts'] = None

        # Locks (blocking)
        try:
            cur.execute("""
                SELECT l.pid, l.relation::regclass, l.mode, l.granted, a.query
                FROM pg_locks l
                LEFT JOIN pg_stat_activity a ON l.pid = a.pid
                WHERE NOT l.granted
                LIMIT 50
            """)
            cols = [d[0] for d in cur.description]
            context['locks'] = [dict(zip(cols, row)) for row in cur.fetchall()]
        except Exception:
            pass

        # Settings
        try:
            cur.execute("""
                SELECT name, setting, unit FROM pg_settings
                WHERE name IN ('shared_buffers', 'work_mem', 'maintenance_work_mem', 'listen_addresses')
            """)
            context['settings'] = {r[0]: (r[1], r[2] or '') for r in cur.fetchall()}
        except Exception:
            context['settings'] = None

        # Replication (optional)
        try:
            cur.execute("SELECT * FROM pg_stat_replication LIMIT 10")
            cols = [d[0] for d in cur.description]
            repl = [dict(zip(cols, row)) for row in cur.fetchall()]
            context['replication'] = repl if repl else None
        except Exception:
            context['replication'] = None

        # Operational KPIs
        try:
            ops = {}
            cur.execute("""
                SELECT count(*)
                FROM pg_stat_activity
                WHERE xact_start IS NOT NULL
                  AND now() - xact_start > interval '5 minutes'
            """)
            ops['long_running_txn_count'] = int((cur.fetchone() or [0])[0] or 0)

            cur.execute("""
                SELECT count(*)
                FROM pg_stat_activity
                WHERE wait_event_type = 'Lock'
            """)
            ops['blocked_sessions'] = int((cur.fetchone() or [0])[0] or 0)

            cur.execute("""
                SELECT
                  COALESCE(SUM(n_live_tup), 0) AS live_tup,
                  COALESCE(SUM(n_dead_tup), 0) AS dead_tup
                FROM pg_stat_user_tables
            """)
            row = cur.fetchone() or (0, 0)
            live_tup = float(row[0] or 0.0)
            dead_tup = float(row[1] or 0.0)
            ops['live_tuples'] = int(live_tup)
            ops['dead_tuples'] = int(dead_tup)
            total_tup = live_tup + dead_tup
            ops['dead_tuple_pct'] = round((dead_tup * 100.0 / total_tup), 2) if total_tup > 0 else 0.0

            cur.execute("""
                SELECT
                  COALESCE(SUM(temp_files), 0) AS temp_files,
                  COALESCE(SUM(temp_bytes), 0) AS temp_bytes
                FROM pg_stat_database
                WHERE datname = current_database()
            """)
            row = cur.fetchone() or (0, 0)
            ops['temp_files'] = int(row[0] or 0)
            ops['temp_bytes_mb'] = round(float(row[1] or 0) / (1024.0 * 1024.0), 2)

            try:
                cur.execute("""
                    SELECT
                      checkpoints_timed,
                      checkpoints_req,
                      buffers_checkpoint,
                      buffers_backend_fsync
                    FROM pg_stat_bgwriter
                """)
                row = cur.fetchone() or (0, 0, 0, 0)
                ops['checkpoints_total'] = int((row[0] or 0) + (row[1] or 0))
                ops['buffers_checkpoint'] = int(row[2] or 0)
                ops['backend_fsync'] = int(row[3] or 0)
            except Exception:
                ops['checkpoints_total'] = 0
                ops['buffers_checkpoint'] = 0
                ops['backend_fsync'] = 0

            try:
                cur.execute("""
                    SELECT COALESCE(MAX(EXTRACT(EPOCH FROM COALESCE(write_lag, flush_lag, replay_lag))), 0)
                    FROM pg_stat_replication
                """)
                ops['replication_lag_seconds'] = round(float((cur.fetchone() or [0])[0] or 0.0), 2)
            except Exception:
                ops['replication_lag_seconds'] = None

            context['ops_kpis'] = ops
            status = {}

            def _sev(value, warn, crit):
                try:
                    v = float(value or 0)
                except Exception:
                    v = 0.0
                if v >= crit:
                    return 'critical'
                if v >= warn:
                    return 'warning'
                return 'healthy'

            status['blocked_sessions'] = _sev(ops.get('blocked_sessions'), 1, 5)
            status['long_running_txn_count'] = _sev(ops.get('long_running_txn_count'), 1, 5)
            status['dead_tuple_pct'] = _sev(ops.get('dead_tuple_pct'), 10, 20)
            status['temp_bytes_mb'] = _sev(ops.get('temp_bytes_mb'), 256, 1024)
            status['backend_fsync'] = _sev(ops.get('backend_fsync'), 1, 25)
            repl_lag = ops.get('replication_lag_seconds')
            if repl_lag is None:
                status['replication_lag_seconds'] = 'na'
            else:
                status['replication_lag_seconds'] = _sev(repl_lag, 60, 300)
            context['ops_status'] = status
        except Exception:
            context['ops_kpis'] = {}
            context['ops_status'] = {}

        # Health summary
        context['health_summary'] = {
            'uptime': context.get('uptime_str'),
            'last_restart': context.get('last_restart'),
            'host_name': conn.host,
            'version': context.get('version', 'NA'),
            'connection_usage_pct': context.get('connections_detail', {}).get('connection_usage_pct'),
            'cache_usage_pct': context.get('cache_hit_pct'),
            'total_databases': len(context.get('databases', [])),
            'total_size_mb': context.get('total_size_mb'),
            'total_size_gb': context.get('total_size_gb'),
            'current_connections': context.get('connections_detail', {}).get('current'),
            'max_connections': context.get('connections_detail', {}).get('max'),
        }
        context['success_msg'] = 'Connection successful!'

        # Chart data
        try:
            conn_detail = context.get('connections_detail') or {}
            chart_dict = {
                'connection_pct': conn_detail.get('connection_usage_pct'),
                'cache_pct': context.get('cache_hit_pct'),
                'db_sizes': [{'name': d['name'], 'size_mb': d['size_mb']} for d in context.get('databases', [])],
            }
            txn = context.get('transaction_stats') or {}
            chart_dict['transactions'] = {
                'labels': ['xact_commit', 'xact_rollback'],
                'values': [txn.get('xact_commit') or 0, txn.get('xact_rollback') or 0],
            }
            tup = context.get('tuple_stats') or {}
            chart_dict['tuples'] = {
                'labels': ['returned', 'fetched', 'inserted', 'updated', 'deleted'],
                'values': [
                    tup.get('tup_returned') or 0,
                    tup.get('tup_fetched') or 0,
                    tup.get('tup_inserted') or 0,
                    tup.get('tup_updated') or 0,
                    tup.get('tup_deleted') or 0,
                ],
            }
            ops = context.get('ops_kpis') or {}
            chart_dict['ops'] = {
                'labels': ['Blocked', 'Long TX', 'Dead Tuple %', 'Temp MB'],
                'values': [
                    ops.get('blocked_sessions') or 0,
                    ops.get('long_running_txn_count') or 0,
                    ops.get('dead_tuple_pct') or 0,
                    ops.get('temp_bytes_mb') or 0,
                ],
            }
            context['chart_data'] = json.dumps(chart_dict)
        except Exception:
            pass

        cur.close()
        pg_conn.close()

    except Exception as e:
        context['error'] = f'Error connecting to PostgreSQL: {str(e)}'

    return render(request, 'postgres_dashboard_detail.html', context)


@login_required
def postgres_database_tables(request, connection_id, database_name):
    from django.shortcuts import get_object_or_404

    conn = get_object_or_404(PostgresConnection, id=connection_id)
    context = {
        'connection': conn,
        'database_name': database_name,
        'tables': [],
        'error': '',
    }

    try:
        import psycopg2
        conn_params = {
            'host': conn.host,
            'port': conn.port or 5432,
            'dbname': database_name,
            'connect_timeout': 5,
        }
        if conn.username:
            conn_params['user'] = conn.username
        if conn.password:
            conn_params['password'] = conn.password
        if conn.sslmode:
            conn_params['sslmode'] = conn.sslmode

        pg_conn = psycopg2.connect(**conn_params)
        pg_conn.set_session(readonly=True)
        cur = pg_conn.cursor()

        cur.execute("""
            SELECT n.nspname AS schema_name, c.relname AS table_name,
                   pg_total_relation_size(c.oid) AS size_bytes,
                   c.reltuples::bigint AS approx_rows
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE c.relkind = 'r'
              AND n.nspname NOT IN ('pg_catalog', 'information_schema')
            ORDER BY n.nspname, c.relname
        """)
        for row in cur.fetchall():
            size_mb = round((row[2] or 0) / (1024 * 1024), 2)
            context['tables'].append({
                'schema': row[0],
                'table_name': row[1],
                'size_mb': size_mb,
                'approx_rows': int(row[3]) if row[3] is not None else None,
            })

        cur.close()
        pg_conn.close()
    except Exception as e:
        context['error'] = str(e)

    return render(request, 'postgres_database_tables.html', context)


@login_required
def clickhouse_dashboard(request):
    from django.shortcuts import redirect

    if request.method == 'POST':
        name = request.POST.get('name', '').strip()
        host = request.POST.get('host', '').strip()
        port = request.POST.get('port', '').strip() or '9000'
        database = request.POST.get('database', '').strip() or 'default'
        username = request.POST.get('username', '').strip()
        password = request.POST.get('password', '')
        protocol = request.POST.get('protocol', 'native').strip() or 'native'

        if not name or not host:
            return render(request, 'clickhouse_dashboard.html', {
                'error': 'Connection Name and Host are required.',
                'connections': ClickhouseConnection.objects.all(),
            })

        try:
            ClickhouseConnection.objects.create(
                name=name,
                host=host,
                port=int(port) if port else 9000,
                database=database,
                username=username,
                password=password,
                protocol=protocol,
            )
            return redirect('clickhouse_dashboard')
        except Exception as e:
            return render(request, 'clickhouse_dashboard.html', {
                'error': f'Failed to save connection: {str(e)}',
                'connections': ClickhouseConnection.objects.all(),
            })

    connections = ClickhouseConnection.objects.all()
    return render(request, 'clickhouse_dashboard.html', {'connections': connections})


@login_required
@require_http_methods(["POST"])
def clickhouse_test_connection(request):
    host = request.POST.get('host', '').strip()
    port = request.POST.get('port', '').strip() or '9000'
    database = request.POST.get('database', '').strip() or 'default'
    username = request.POST.get('username', '').strip()
    password = request.POST.get('password', '')
    protocol = request.POST.get('protocol', 'native').strip() or 'native'

    if not host:
        return JsonResponse({'ok': False, 'message': 'Host is required.'})

    try:
        if protocol == 'http':
            import clickhouse_connect

            client = clickhouse_connect.get_client(
                host=host,
                port=int(port) if port else 8123,
                username=username or 'default',
                password=password or '',
                database=database or 'default',
                connect_timeout=5,
                send_receive_timeout=10,
            )
            client.query('SELECT 1')
        else:
            from clickhouse_driver import Client

            client = Client(
                host=host,
                port=int(port) if port else 9000,
                user=username or 'default',
                password=password or '',
                database=database or 'default',
                connect_timeout=5,
                send_receive_timeout=5,
            )
            client.execute('SELECT 1')

        return JsonResponse({'ok': True, 'message': 'ClickHouse connection successful.'})
    except Exception as e:
        return JsonResponse({'ok': False, 'message': f'Connection failed: {str(e)}'})


@login_required
def clickhouse_connection_delete(request, connection_id):
    from django.shortcuts import redirect, get_object_or_404

    conn = get_object_or_404(ClickhouseConnection, id=connection_id)
    if request.method == 'POST':
        conn.delete()
        return redirect('clickhouse_dashboard')
    return redirect('clickhouse_dashboard')


@login_required
def clickhouse_dashboard_detail(request, connection_id):
    import json
    from datetime import datetime, timedelta
    from django.shortcuts import get_object_or_404

    conn = get_object_or_404(ClickhouseConnection, id=connection_id)

    context = {
        'error': '',
        'connection': conn,
        'databases': [],
        'health_summary': None,
        'connections_detail': None,
        'memory': None,
        'events': None,
        'asynchronous_metrics': None,
        'long_running_queries': [],
        'replication': None,
        'chart_data': '{}',
        'total_size_mb': 0,
        'total_size_gb': 0,
    }

    def _execute_queries_native(ch_conn, port_override=None):
        from clickhouse_driver import Client

        client = Client(
            host=ch_conn.host,
            port=port_override or ch_conn.port or 9000,
            user=ch_conn.username or 'default',
            password=ch_conn.password or '',
            database=ch_conn.database or 'default',
            connect_timeout=5,
            send_receive_timeout=5,
        )

        def q(sql):
            return client.execute(sql)

        return client, q

    def _execute_queries_http(ch_conn, port_override=None):
        import clickhouse_connect

        client = clickhouse_connect.get_client(
            host=ch_conn.host,
            port=port_override or ch_conn.port or 8123,
            username=ch_conn.username or 'default',
            password=ch_conn.password or '',
            database=ch_conn.database or 'default',
            connect_timeout=5,
            send_receive_timeout=10,
        )

        def q(sql):
            result = client.query(sql)
            return result.result_rows or []

        return client, q

    try:
        # Build client based on protocol with fallback to avoid false-offline
        protocol = str(conn.protocol or "native").strip().lower()
        preferred_port = int(conn.port or (8123 if protocol == "http" else 9000))
        candidates = [(protocol, preferred_port)]
        if protocol == "http":
            candidates.append(("native", 9000))
        else:
            candidates.append(("http", 8123))

        client = None
        q = None
        last_ex = None
        for mode, prt in candidates:
            try:
                if mode == "http":
                    client, q = _execute_queries_http(conn, port_override=prt)
                else:
                    client, q = _execute_queries_native(conn, port_override=prt)
                q("SELECT 1")
                break
            except Exception as ex:
                last_ex = ex
                client = None
                q = None
                continue
        if q is None:
            raise Exception(last_ex or "Unable to connect to ClickHouse with configured protocol/port.")

        # Version
        try:
            rows = q('SELECT version()')
            context['version'] = rows[0][0] if rows else 'NA'
        except Exception:
            context['version'] = 'NA'

        # Uptime and last restart
        uptime_seconds = None
        try:
            rows = q('SELECT uptime()')
            if rows and rows[0]:
                uptime_seconds = int(rows[0][0])
        except Exception:
            # Fallback to asynchronous metrics if uptime() is unavailable
            try:
                rows = q("SELECT value FROM system.asynchronous_metrics WHERE metric = 'Uptime'")
                if rows and rows[0]:
                    uptime_seconds = int(rows[0][0])
            except Exception:
                uptime_seconds = None

        uptime_str = None
        last_restart = None
        if uptime_seconds is not None:
            try:
                days, r = divmod(uptime_seconds, 86400)
                hours, r = divmod(r, 3600)
                mins, secs = divmod(r, 60)
                if days > 0:
                    uptime_str = f"{int(days)}d {int(hours)}h {int(mins)}m"
                elif hours > 0:
                    uptime_str = f"{int(hours)}h {int(mins)}m"
                else:
                    uptime_str = f"{int(mins)}m {int(secs)}s"
                last_restart = (datetime.utcnow() - timedelta(seconds=uptime_seconds)).strftime('%Y-%m-%d %H:%M UTC')
            except Exception:
                uptime_str = None
                last_restart = None

        # Basic server info
        host_name = conn.host
        replication_state = 'STANDALONE'

        # Databases overview and sizes
        try:
            rows = q("""
                SELECT
                    d.name AS database,
                    (SELECT count() FROM system.tables t WHERE t.database = d.name) AS tables_count,
                    (SELECT round(coalesce(sum(bytes_on_disk), 0) / 1048576, 2) FROM system.parts p WHERE p.database = d.name AND p.active) AS size_mb
                FROM system.databases d
                ORDER BY d.name
            """)
            db_list = []
            total_size_mb = 0.0
            total_tables = 0
            for row in rows:
                db_name = row[0]
                tables_count = int(row[1] or 0)
                size_mb = float(row[2] or 0.0)
                total_size_mb += size_mb
                total_tables += tables_count
                db_list.append({
                    'name': db_name,
                    'tables_count': tables_count,
                    'size_mb': size_mb,
                })
            context['databases'] = db_list
            context['total_size_mb'] = round(total_size_mb, 2)
            context['total_size_gb'] = round(total_size_mb / 1024, 2)
            context['total_tables'] = total_tables
        except Exception:
            pass

        # Metrics from system.metrics
        metrics = {}
        try:
            rows = q("""
                SELECT metric, value
                FROM system.metrics
                WHERE metric IN (
                    'TCPConnection',
                    'HTTPConnection',
                    'Query',
                    'SelectQuery',
                    'InsertQuery',
                    'FailedQuery',
                    'Read',
                    'WrittenBytes'
                )
            """)
            for m, v in rows:
                metrics[str(m)] = float(v)
            context['metrics'] = metrics
        except Exception:
            context['metrics'] = None

        # Asynchronous metrics (for memory / cache)
        async_metrics = {}
        try:
            rows = q("""
                SELECT metric, value
                FROM system.asynchronous_metrics
                WHERE metric IN (
                    'MemoryTracking',
                    'UncompressedCacheBytes',
                    'MarkCacheBytes',
                    'MaxPartCountForPartition'
                )
            """)
            for m, v in rows:
                async_metrics[str(m)] = float(v)
            context['asynchronous_metrics'] = async_metrics
        except Exception:
            context['asynchronous_metrics'] = None

        # Simple memory summary in MB
        memory_mb = None
        if async_metrics.get('MemoryTracking') is not None:
            memory_mb = round(async_metrics['MemoryTracking'] / (1024 * 1024), 2)
        context['memory'] = {
            'memory_tracking_mb': memory_mb,
            'uncompressed_cache_mb': round(async_metrics.get('UncompressedCacheBytes', 0) / (1024 * 1024), 2)
            if async_metrics else None,
            'mark_cache_mb': round(async_metrics.get('MarkCacheBytes', 0) / (1024 * 1024), 2)
            if async_metrics else None,
        }

        # Events (queries, inserts, errors)
        events = {}
        try:
            rows = q("""
                SELECT event, value
                FROM system.events
                WHERE event IN (
                    'Query',
                    'SelectQuery',
                    'InsertQuery',
                    'FailedQuery'
                )
            """)
            for e_name, v in rows:
                events[str(e_name)] = float(v)
            context['events'] = events
        except Exception:
            context['events'] = None

        # Long-running queries (>= 1s)
        try:
            rows = q("""
                SELECT
                    query_id,
                    user,
                    database,
                    elapsed,
                    left(query, 200) AS query
                FROM system.processes
                WHERE elapsed >= 1
                ORDER BY elapsed DESC
                LIMIT 50
            """)
            long_running = []
            for r in rows:
                long_running.append({
                    'query_id': r[0],
                    'user': r[1],
                    'database': r[2],
                    'elapsed': r[3],
                    'query': r[4],
                })
            context['long_running_queries'] = long_running
        except Exception:
            context['long_running_queries'] = []

        # Replication summary (if any)
        try:
            rows = q("""
                SELECT database, table, is_leader, is_readonly, absolute_delay
                FROM system.replicas
                LIMIT 20
            """)
            replicas = []
            for r in rows:
                replicas.append({
                    'database': r[0],
                    'table': r[1],
                    'is_leader': r[2],
                    'is_readonly': r[3],
                    'absolute_delay': r[4],
                })
            context['replication'] = replicas if replicas else None
            if replicas:
                replication_state = 'REPLICATED'
        except Exception:
            context['replication'] = None

        # Health summary
        connection_usage_pct = None
        if metrics.get('TCPConnection') or metrics.get('HTTPConnection'):
            current_conn = (metrics.get('TCPConnection') or 0) + (metrics.get('HTTPConnection') or 0)
            connection_usage_pct = 0.0 if current_conn == 0 else None

        context['health_summary'] = {
            'uptime': uptime_str,
            'last_restart': last_restart,
            'host_name': host_name,
            'version': context.get('version', 'NA'),
            'replication_state': replication_state,
            'connection_usage_pct': connection_usage_pct,
            'cache_usage_pct': None,
            'total_databases': len(context.get('databases', [])),
            'total_tables': context.get('total_tables', 0),
            'total_size_mb': context.get('total_size_mb'),
            'total_size_gb': context.get('total_size_gb'),
        }
        context['connections_detail'] = {
            'tcp_connections': metrics.get('TCPConnection') if metrics else None,
            'http_connections': metrics.get('HTTPConnection') if metrics else None,
            'connection_usage_pct': connection_usage_pct,
        }

        # Chart data for UI
        try:
            chart_dict = {
                'connection_pct': connection_usage_pct,
                'db_sizes': [
                    {'name': d['name'], 'size_mb': d['size_mb']} for d in context.get('databases', [])
                ],
                'queries': {
                    'labels': ['Query', 'SelectQuery', 'InsertQuery', 'FailedQuery'],
                    'values': [
                        events.get('Query') if events else 0,
                        events.get('SelectQuery') if events else 0,
                        events.get('InsertQuery') if events else 0,
                        events.get('FailedQuery') if events else 0,
                    ],
                },
                'memory': {
                    'labels': ['MemoryTracking (MB)', 'Uncompressed cache (MB)', 'Mark cache (MB)'],
                    'values': [
                        context['memory'].get('memory_tracking_mb') or 0,
                        context['memory'].get('uncompressed_cache_mb') or 0,
                        context['memory'].get('mark_cache_mb') or 0,
                    ],
                },
            }
            context['chart_data'] = json.dumps(chart_dict)
        except Exception:
            pass

        context['success_msg'] = 'Connection successful!'
        try:
            if hasattr(client, 'disconnect'):
                client.disconnect()
            elif hasattr(client, 'close'):
                client.close()
        except Exception:
            pass

    except Exception as e:
        context['error'] = f'Error connecting to ClickHouse: {str(e)}'

    return render(request, 'clickhouse_dashboard_detail.html', context)


@login_required
def clickhouse_database_tables(request, connection_id, database_name):
    from django.shortcuts import get_object_or_404

    conn = get_object_or_404(ClickhouseConnection, id=connection_id)
    context = {
        'connection': conn,
        'database_name': database_name,
        'tables': [],
        'error': '',
    }

    try:
        if conn.protocol == 'http':
            import clickhouse_connect
            client = clickhouse_connect.get_client(
                host=conn.host,
                port=conn.port or 8123,
                username=conn.username or 'default',
                password=conn.password or '',
                database=database_name,
                connect_timeout=5,
                send_receive_timeout=10,
            )
            result = client.query(
                """
                SELECT
                    name,
                    engine,
                    total_rows,
                    round(total_bytes / 1048576, 2) AS size_mb
                FROM system.tables
                WHERE database = %(db)s
                ORDER BY name
                """,
                parameters={'db': database_name},
            )
            rows = result.result_rows or []
        else:
            from clickhouse_driver import Client
            client = Client(
                host=conn.host,
                port=conn.port or 9000,
                user=conn.username or 'default',
                password=conn.password or '',
                database=database_name,
                connect_timeout=5,
                send_receive_timeout=5,
            )
            rows = client.execute(
                """
                SELECT
                    name,
                    engine,
                    total_rows,
                    round(total_bytes / 1048576, 2) AS size_mb
                FROM system.tables
                WHERE database = %(db)s
                ORDER BY name
                """,
                {'db': database_name},
            )

        for r in rows:
            context['tables'].append({
                'table_name': r[0],
                'engine': r[1],
                'rows': r[2],
                'size_mb': r[3],
            })

        try:
            if hasattr(client, 'disconnect'):
                client.disconnect()
            elif hasattr(client, 'close'):
                client.close()
        except Exception:
            pass

    except Exception as e:
        context['error'] = str(e)

    return render(request, 'clickhouse_database_tables.html', context)


@login_required
def mysql_dashboard(request):
    from django.shortcuts import redirect
    if request.method == 'POST':
        name = request.POST.get('name', '').strip()
        host = request.POST.get('host', '').strip()
        port = request.POST.get('port', '3306')
        database = request.POST.get('database', '').strip()
        username = request.POST.get('username', '').strip()
        password = request.POST.get('password', '')
        if not name or not host:
            return render(request, 'mysql_dashboard.html', {
                'error': 'Connection Name and Host are required.',
                'connections': MySQLConnection.objects.all()
            })
        try:
            MySQLConnection.objects.create(
                name=name,
                host=host,
                port=int(port) if port else 3306,
                database=database,
                username=username,
                password=password
            )
            return redirect('mysql_dashboard')
        except Exception as e:
            return render(request, 'mysql_dashboard.html', {
                'error': f'Failed to save connection: {str(e)}',
                'connections': MySQLConnection.objects.all()
            })
    connections = MySQLConnection.objects.all()
    return render(request, 'mysql_dashboard.html', {'connections': connections})


@login_required
@require_http_methods(["POST"])
def mysql_test_connection(request):
    host = request.POST.get('host', '').strip()
    port = request.POST.get('port', '3306')
    database = request.POST.get('database', '').strip()
    username = request.POST.get('username', '').strip()
    password = request.POST.get('password', '')

    if not host:
        return JsonResponse({'ok': False, 'message': 'Host is required.'})

    try:
        import mysql.connector

        db_conn = mysql.connector.connect(
            host=host,
            port=int(port) if port else 3306,
            database=database or None,
            user=username or None,
            password=password or None,
            connection_timeout=5,
        )
        db_conn.close()
        return JsonResponse({'ok': True, 'message': 'MySQL connection successful.'})
    except Exception as e:
        return JsonResponse({'ok': False, 'message': f'Connection failed: {str(e)}'})


@login_required
def mysql_connection_delete(request, connection_id):
    from django.shortcuts import redirect, get_object_or_404
    conn = get_object_or_404(MySQLConnection, id=connection_id)
    if request.method == 'POST':
        conn.delete()
        return redirect('mysql_dashboard')
    return redirect('mysql_dashboard')


@login_required
def mysql_dashboard_detail(request, connection_id):
    import json
    from datetime import datetime, timedelta
    from django.shortcuts import get_object_or_404

    conn = get_object_or_404(MySQLConnection, id=connection_id)
    context = {
        'error': '',
        'connection': conn,
        'databases': [],
        'health_summary': None,
        'connections_detail': None,
        'memory': None,
        'process_list': [],
        'long_running_queries': [],
        'replication': None,
        'network': None,
        'query_stats': None,
        'slow_query_config': None,
        'chart_data': '{}',
        'total_size_mb': 0,
        'total_size_gb': 0,
        'total_tables': 0,
    }

    def _get_status(cursor, key):
        try:
            cursor.execute("SHOW GLOBAL STATUS LIKE %s", (key,))
            row = cursor.fetchone()
            if not row:
                return None
            val = row.get('Value', row[1]) if isinstance(row, dict) else row[1]
            return int(val) if val is not None else None
        except Exception:
            return None

    def _get_variable(cursor, key):
        try:
            cursor.execute("SHOW VARIABLES LIKE %s", (key,))
            row = cursor.fetchone()
            if not row:
                return None
            return row.get('Value', row[1]) if isinstance(row, dict) else row[1]
        except Exception:
            return None

    try:
        import mysql.connector
        db_conn = mysql.connector.connect(
            host=conn.host,
            port=conn.port or 3306,
            user=conn.username or None,
            password=conn.password or None,
            database=conn.database or None,
            connection_timeout=5,
        )
        cur = db_conn.cursor(dictionary=True)

        # Version
        try:
            cur.execute("SELECT VERSION() AS v")
            row = cur.fetchone()
            context['version'] = row.get('v', row.get('VERSION()', 'NA')) if row else 'NA'
        except Exception:
            context['version'] = 'NA'

        # Uptime and last restart
        uptime_seconds = _get_status(cur, 'Uptime')

        uptime_str = None
        last_restart = None
        if uptime_seconds is not None:
            days, r = divmod(uptime_seconds, 86400)
            hours, r = divmod(r, 3600)
            mins, secs = divmod(r, 60)
            uptime_str = f"{int(days)}d {int(hours)}h {int(mins)}m" if days else f"{int(hours)}h {int(mins)}m"
            last_restart = (datetime.utcnow() - timedelta(seconds=uptime_seconds)).strftime('%Y-%m-%d %H:%M UTC')

        # Host name
        try:
            cur.execute("SELECT @@hostname AS h")
            row = cur.fetchone()
            host_name = (row.get('h') or row.get('@@hostname') or conn.host) if row else conn.host
        except Exception:
            host_name = conn.host

        # Replication
        replication_state = 'STANDALONE'
        repl_data = None
        try:
            cur.execute("SHOW REPLICA STATUS")
            repl_rows = cur.fetchall()
        except Exception:
            try:
                cur.execute("SHOW SLAVE STATUS")
                repl_rows = cur.fetchall()
            except Exception:
                repl_rows = []
        if repl_rows and len(repl_rows) > 0:
            replication_state = 'REPLICA'
            repl_data = repl_rows[0] if isinstance(repl_rows[0], dict) else dict(zip([d[0] for d in cur.description], repl_rows[0])) if cur.description else None

        # Connections
        threads_connected = _get_status(cur, 'Threads_connected')
        max_conn = _get_variable(cur, 'max_connections')
        if max_conn is not None:
            try:
                max_conn = int(max_conn)
            except (ValueError, TypeError):
                max_conn = None
        connection_usage_pct = round(100 * threads_connected / max_conn, 1) if (threads_connected is not None and max_conn) else None
        context['connections_detail'] = {
            'current': threads_connected,
            'max': max_conn,
            'connection_usage_pct': connection_usage_pct,
        }

        # InnoDB buffer pool / cache usage
        cache_usage_pct = None
        try:
            read_requests = _get_status(cur, 'Innodb_buffer_pool_read_requests')
            reads = _get_status(cur, 'Innodb_buffer_pool_reads')
            if read_requests is not None and reads is not None and (read_requests + reads) > 0:
                cache_usage_pct = round(100 * read_requests / (read_requests + reads), 1)
        except Exception:
            pass
        pages_data = _get_status(cur, 'Innodb_buffer_pool_pages_data')
        pages_total = _get_status(cur, 'Innodb_buffer_pool_pages_total')
        if cache_usage_pct is None and pages_total and pages_total > 0 and pages_data is not None:
            cache_usage_pct = round(100 * pages_data / pages_total, 1)
        buffer_pool_size = _get_variable(cur, 'innodb_buffer_pool_size')
        if buffer_pool_size is not None:
            try:
                buffer_pool_size = int(buffer_pool_size)
            except (ValueError, TypeError):
                buffer_pool_size = None
        context['memory'] = {
            'buffer_pool_size_mb': round(buffer_pool_size / (1024 * 1024), 2) if buffer_pool_size else None,
            'pages_data': pages_data,
            'pages_total': pages_total,
            'read_requests': _get_status(cur, 'Innodb_buffer_pool_read_requests'),
            'reads': _get_status(cur, 'Innodb_buffer_pool_reads'),
            'cache_usage_pct': cache_usage_pct,
        }

        # Default storage engine
        storage_engine = _get_variable(cur, 'default_storage_engine') or 'InnoDB'

        # Databases, tables, sizes from information_schema
        try:
            cur.execute("""
                SELECT table_schema AS db_name,
                       COUNT(*) AS tables_count,
                       COALESCE(SUM(data_length + index_length), 0) AS size_bytes
                FROM information_schema.TABLES
                WHERE table_schema NOT IN ('information_schema', 'performance_schema', 'sys', 'mysql')
                GROUP BY table_schema
                ORDER BY table_schema
            """)
            rows = cur.fetchall()
            db_list = []
            total_size_bytes = 0
            total_tables = 0
            for row in rows:
                if isinstance(row, dict):
                    db_name = row.get('db_name')
                    tables_count = int(row.get('tables_count', 0))
                    size_bytes = int(row.get('size_bytes', 0) or 0)
                else:
                    db_name = row[0]
                    tables_count = int(row[1] or 0)
                    size_bytes = int(row[2] or 0)
                total_size_bytes += size_bytes
                total_tables += tables_count
                db_list.append({
                    'name': db_name,
                    'tables_count': tables_count,
                    'size_mb': round(size_bytes / (1024 * 1024), 2),
                })
            context['databases'] = db_list
            context['total_size_mb'] = round(total_size_bytes / (1024 * 1024), 2)
            context['total_size_gb'] = round(context['total_size_mb'] / 1024, 2)
            context['total_tables'] = total_tables
        except Exception:
            pass

        # Process list
        try:
            cur.execute("SHOW FULL PROCESSLIST")
            cols = [d[0] for d in cur.description] if cur.description else []
            for row in cur.fetchall():
                if isinstance(row, dict):
                    context['process_list'].append(row)
                else:
                    context['process_list'].append(dict(zip(cols, row)))
        except Exception:
            pass

        # Long-running queries (time >= 1 second)
        for p in context['process_list']:
            t = p.get('Time') or p.get('time') or 0
            try:
                t = int(t)
            except (ValueError, TypeError):
                t = 0
            if t >= 1 and (p.get('Info') or p.get('info') or '').strip():
                context['long_running_queries'].append(p)

        # Replication data for panel (filter to key fields, convert bytes to str for template)
        if repl_data and isinstance(repl_data, dict):
            repl_keys = [
                'Slave_IO_Running', 'Slave_SQL_Running', 'Replica_IO_Running', 'Replica_SQL_Running',
                'Seconds_Behind_Master', 'Replica_SQL_Running_State', 'Master_Host', 'Source_Host',
            ]
            ctx_repl = {}
            for k, v in repl_data.items():
                if k in repl_keys and v is not None:
                    ctx_repl[k] = v.decode('utf-8', errors='replace') if isinstance(v, bytes) else str(v)
            context['replication'] = ctx_repl if ctx_repl else None
        else:
            context['replication'] = repl_data

        # Network
        bytes_in = _get_status(cur, 'Bytes_received')
        bytes_out = _get_status(cur, 'Bytes_sent')
        context['network'] = {
            'bytes_received': bytes_in,
            'bytes_sent': bytes_out,
        }

        # Query stats
        context['query_stats'] = {
            'Com_select': _get_status(cur, 'Com_select'),
            'Com_insert': _get_status(cur, 'Com_insert'),
            'Com_update': _get_status(cur, 'Com_update'),
            'Com_delete': _get_status(cur, 'Com_delete'),
            'Questions': _get_status(cur, 'Questions'),
            'Slow_queries': _get_status(cur, 'Slow_queries'),
        }

        # Slow query config
        context['slow_query_config'] = {
            'slow_query_log': _get_variable(cur, 'slow_query_log'),
            'long_query_time': _get_variable(cur, 'long_query_time'),
        }

        # Health summary
        context['health_summary'] = {
            'uptime': uptime_str,
            'last_restart': last_restart,
            'host_name': host_name,
            'version': context.get('version', 'NA'),
            'replication_state': replication_state,
            'connection_usage_pct': connection_usage_pct,
            'cache_usage_pct': cache_usage_pct,
            'total_databases': len(context.get('databases', [])),
            'total_tables': context.get('total_tables', 0),
            'total_size_mb': context.get('total_size_mb'),
            'total_size_gb': context.get('total_size_gb'),
            'current_connections': threads_connected,
            'max_connections': max_conn,
            'storage_engine': storage_engine,
        }
        context['success_msg'] = 'Connection successful!'

        # Chart data
        try:
            chart_dict = {
                'connection_pct': connection_usage_pct,
                'cache_pct': cache_usage_pct,
                'db_sizes': [{'name': d['name'], 'size_mb': d['size_mb']} for d in context.get('databases', [])],
            }
            qs = context.get('query_stats') or {}
            chart_dict['query_stats'] = {
                'labels': ['Com_select', 'Com_insert', 'Com_update', 'Com_delete'],
                'values': [
                    qs.get('Com_select') or 0,
                    qs.get('Com_insert') or 0,
                    qs.get('Com_update') or 0,
                    qs.get('Com_delete') or 0,
                ],
            }
            context['chart_data'] = json.dumps(chart_dict)
        except Exception:
            pass

        cur.close()
        db_conn.close()

    except Exception as e:
        context['error'] = f'Error connecting to MySQL: {str(e)}'

    return render(request, 'mysql_dashboard_detail.html', context)


@login_required
def mysql_database_tables(request, connection_id, database_name):
    from django.shortcuts import get_object_or_404

    conn = get_object_or_404(MySQLConnection, id=connection_id)
    context = {
        'connection': conn,
        'database_name': database_name,
        'tables': [],
        'error': '',
    }

    try:
        import mysql.connector
        db_conn = mysql.connector.connect(
            host=conn.host,
            port=conn.port or 3306,
            user=conn.username or None,
            password=conn.password or None,
            database=database_name,
            connection_timeout=5,
        )
        cur = db_conn.cursor(dictionary=True)
        cur.execute("""
            SELECT table_name, engine, table_rows,
                   ROUND(COALESCE(data_length + index_length, 0) / 1048576, 2) AS size_mb
            FROM information_schema.TABLES
            WHERE table_schema = %s
            ORDER BY (data_length + index_length) DESC
        """, (database_name,))
        for row in cur.fetchall():
            context['tables'].append({
                'table_name': row.get('table_name', row.get('TABLE_NAME', '')),
                'engine': row.get('engine', row.get('ENGINE', '')),
                'rows': row.get('table_rows', row.get('TABLE_ROWS')),
                'size_mb': row.get('size_mb', 0),
            })
        cur.close()
        db_conn.close()
    except Exception as e:
        context['error'] = str(e)

    return render(request, 'mysql_database_tables.html', context)


@login_required
def oracle_dashboard(request):
    from django.shortcuts import redirect

    if request.method == 'POST':
        name = request.POST.get('name', '').strip()
        host = request.POST.get('host', '').strip()
        port = request.POST.get('port', '').strip() or '1521'
        service_name = request.POST.get('service_name', '').strip()
        sid = request.POST.get('sid', '').strip()
        username = request.POST.get('username', '').strip()
        password = request.POST.get('password', '')

        if not name or not host:
            return render(request, 'oracle_dashboard.html', {
                'error': 'Connection Name and Host are required.',
                'connections': OracleConnection.objects.all(),
            })

        try:
            OracleConnection.objects.create(
                name=name,
                host=host,
                port=int(port) if port else 1521,
                service_name=service_name,
                sid=sid,
                username=username,
                password=password,
            )
            return redirect('oracle_dashboard')
        except Exception as e:
            return render(request, 'oracle_dashboard.html', {
                'error': f'Failed to save connection: {str(e)}',
                'connections': OracleConnection.objects.all(),
            })

    connections = OracleConnection.objects.all()
    return render(request, 'oracle_dashboard.html', {'connections': connections})


@login_required
@require_http_methods(["POST"])
def oracle_test_connection(request):
    host = request.POST.get('host', '').strip()
    port = request.POST.get('port', '').strip() or '1521'
    service_name = request.POST.get('service_name', '').strip()
    sid = request.POST.get('sid', '').strip()
    username = request.POST.get('username', '').strip()
    password = request.POST.get('password', '')

    if not host:
        return JsonResponse({'ok': False, 'message': 'Host is required.'})

    try:
        import oracledb

        connect_kwargs = {
            'host': host,
            'port': int(port) if port else 1521,
            'user': username or None,
            'password': password or None,
            'timeout': 5,
        }

        if service_name:
            connect_kwargs['service_name'] = service_name
        elif sid:
            connect_kwargs['sid'] = sid

        db_conn = oracledb.connect(**connect_kwargs)
        db_conn.close()
        return JsonResponse({'ok': True, 'message': 'Oracle connection successful.'})
    except Exception as e:
        return JsonResponse({'ok': False, 'message': f'Connection failed: {str(e)}'})


@login_required
def oracle_connection_delete(request, connection_id):
    from django.shortcuts import redirect, get_object_or_404

    conn = get_object_or_404(OracleConnection, id=connection_id)
    if request.method == 'POST':
        conn.delete()
        return redirect('oracle_dashboard')
    return redirect('oracle_dashboard')


@login_required
def oracle_dashboard_detail(request, connection_id):
    import json
    from datetime import datetime, timedelta
    from django.shortcuts import get_object_or_404

    conn = get_object_or_404(OracleConnection, id=connection_id)
    context = {
        'error': '',
        'connection': conn,
        'databases': [],
        'health_summary': None,
        'connections_detail': None,
        'memory': None,
        'process_list': [],
        'long_running_sessions': [],
        'wait_events': None,
        'network': None,
        'chart_data': '{}',
        'total_size_mb': 0,
        'total_size_gb': 0,
        'total_tables': 0,
    }

    def _safe_fetch_one_dict(cursor):
        row = cursor.fetchone()
        if row is None:
            return None
        cols = [d[0] for d in cursor.description]
        return dict(zip(cols, row))

    try:
        import oracledb

        host = conn.host
        port = conn.port or 1521
        service_name = (conn.service_name or '').strip() or None
        sid = (conn.sid or '').strip() or None

        connect_kwargs = {
            'user': conn.username or None,
            'password': conn.password or None,
            'host': host,
            'port': port,
            'timeout': 5,
        }
        if service_name:
            connect_kwargs['service_name'] = service_name
        if sid and not service_name:
            connect_kwargs['sid'] = sid

        db_conn = oracledb.connect(**connect_kwargs)
        cur = db_conn.cursor()

        # Version & instance/database info
        version = 'NA'
        try:
            cur.execute("SELECT banner FROM v$version WHERE ROWNUM = 1")
            row = cur.fetchone()
            if row and row[0]:
                version = str(row[0]).strip()
        except Exception:
            pass

        instance_name = None
        host_name = conn.host
        startup_time = None
        try:
            cur.execute("SELECT instance_name, host_name, startup_time FROM v$instance")
            row = cur.fetchone()
            if row:
                instance_name = row[0]
                host_name = row[1] or host_name
                startup_time = row[2]
        except Exception:
            pass

        database_name = None
        database_role = None
        open_mode = None
        try:
            cur.execute("SELECT name, database_role, open_mode FROM v$database")
            row = cur.fetchone()
            if row:
                database_name = row[0]
                database_role = row[1]
                open_mode = row[2]
        except Exception:
            pass

        # Uptime & last restart
        uptime_str = None
        last_restart = None
        if startup_time is not None:
            try:
                # startup_time is a datetime in DB timezone
                start_naive = startup_time.replace(tzinfo=None)
                uptime_seconds = (datetime.utcnow() - start_naive).total_seconds()
                days, r = divmod(int(max(0, uptime_seconds)), 86400)
                hours, r = divmod(r, 3600)
                mins, secs = divmod(r, 60)
                uptime_str = f"{days}d {hours}h {mins}m" if days else f"{hours}h {mins}m"
                last_restart = start_naive.strftime('%Y-%m-%d %H:%M UTC')
            except Exception:
                uptime_str = None
                last_restart = None

        # Sessions / connections
        current_sessions = None
        max_sessions = None
        connection_usage_pct = None
        try:
            cur.execute("SELECT COUNT(*) FROM v$session WHERE type = 'USER'")
            row = cur.fetchone()
            current_sessions = int(row[0]) if row and row[0] is not None else 0
        except Exception:
            current_sessions = None

        try:
            cur.execute(
                "SELECT current_utilization, limit_value FROM v$resource_limit WHERE resource_name = 'sessions'"
            )
            row = cur.fetchone()
            if row:
                # row[0] is current utilization; row[1] can be 'UNLIMITED'
                try:
                    max_sessions = int(row[1])
                except (ValueError, TypeError):
                    max_sessions = None
        except Exception:
            max_sessions = None

        if current_sessions is not None and max_sessions:
            try:
                connection_usage_pct = round(100 * current_sessions / max_sessions, 1)
            except Exception:
                connection_usage_pct = None

        context['connections_detail'] = {
            'current': current_sessions,
            'max': max_sessions,
            'connection_usage_pct': connection_usage_pct,
        }

        # Buffer cache / cache usage
        cache_usage_pct = None
        memory = {}
        try:
            cur.execute(
                """
                SELECT name, value
                FROM v$sysstat
                WHERE name IN ('db block gets', 'consistent gets', 'physical reads')
                """
            )
            stats = {str(name): float(value) for (name, value) in cur.fetchall() or []}
            db_block_gets = stats.get('db block gets', 0.0)
            consistent_gets = stats.get('consistent gets', 0.0)
            physical_reads = stats.get('physical reads', 0.0)
            logical_reads = db_block_gets + consistent_gets
            if logical_reads > 0:
                hit_ratio = 1.0 - (physical_reads / logical_reads)
                cache_usage_pct = round(hit_ratio * 100.0, 1)
            memory['db_block_gets'] = db_block_gets
            memory['consistent_gets'] = consistent_gets
            memory['physical_reads'] = physical_reads
        except Exception:
            pass

        # Total schemas, tables, sizes (dba_segments / all_segments)
        db_list = []
        total_size_bytes = 0
        total_tables = 0
        total_schemas = 0
        def _load_segments(view_name):
            nonlocal db_list, total_size_bytes, total_tables, total_schemas
            cur.execute(
                f"""
                SELECT owner AS schema_name,
                       COUNT(DISTINCT segment_name) AS segments_count,
                       SUM(bytes) AS size_bytes
                FROM {view_name}
                WHERE segment_type IN ('TABLE', 'TABLE PARTITION', 'TABLE SUBPARTITION')
                GROUP BY owner
                ORDER BY owner
                """
            )
            rows = cur.fetchall() or []
            for schema_name, segments_count, size_bytes in rows:
                size_bytes = size_bytes or 0
                total_size_bytes += size_bytes
                total_tables += int(segments_count or 0)
                total_schemas += 1
                db_list.append({
                    'name': schema_name,
                    'tables_count': int(segments_count or 0),
                    'size_mb': round(size_bytes / (1024 * 1024), 2),
                })

        try:
            try:
                _load_segments('dba_segments')
            except Exception:
                _load_segments('all_segments')
        except Exception:
            db_list = []
            total_size_bytes = 0
            total_tables = 0
            total_schemas = 0

        context['databases'] = db_list
        context['total_size_mb'] = round(total_size_bytes / (1024 * 1024), 2)
        context['total_size_gb'] = round(context['total_size_mb'] / 1024, 2) if context['total_size_mb'] else 0
        context['total_tables'] = total_tables

        # Session activity (process list)
        try:
            cur.execute(
                """
                SELECT sid, serial#, username, machine, program, status, event,
                       wait_class, blocking_session, last_call_et, sql_id
                FROM v$session
                WHERE username IS NOT NULL
                ORDER BY last_call_et DESC
                FETCH FIRST 100 ROWS ONLY
                """
            )
            cols = [d[0] for d in cur.description] if cur.description else []
            for row in cur.fetchall() or []:
                context['process_list'].append(dict(zip(cols, row)))
        except Exception:
            pass

        # Long-running sessions (>= 60 seconds)
        for s in context['process_list']:
            secs = s.get('LAST_CALL_ET') or s.get('last_call_et') or 0
            try:
                secs = int(secs)
            except (ValueError, TypeError):
                secs = 0
            status = str(s.get('STATUS') or s.get('status') or '').upper()
            if secs >= 60 and status == 'ACTIVE':
                context['long_running_sessions'].append(s)

        # Simple wait events summary (by event name)
        try:
            cur.execute(
                """
                SELECT event, total_waits, time_waited
                FROM v$system_event
                WHERE event NOT LIKE 'SQL*Net message from client%'
                ORDER BY time_waited DESC
                FETCH FIRST 20 ROWS ONLY
                """
            )
            cols = [d[0] for d in cur.description] if cur.description else []
            context['wait_events'] = [dict(zip(cols, row)) for row in cur.fetchall() or []]
        except Exception:
            context['wait_events'] = None

        # Network (approximate)
        try:
            cur.execute(
                """
                SELECT name, value
                FROM v$sysstat
                WHERE name IN (
                    'bytes sent via SQL*Net to client',
                    'bytes received via SQL*Net from client'
                )
                """
            )
            stats = {str(name): float(value) for (name, value) in cur.fetchall() or []}
            context['network'] = {
                'bytes_sent': stats.get('bytes sent via SQL*Net to client'),
                'bytes_received': stats.get('bytes received via SQL*Net from client'),
            }
        except Exception:
            context['network'] = None

        # Replication / role
        if database_role:
            if 'STANDBY' in str(database_role).upper():
                replication_state = 'STANDBY'
            elif 'PRIMARY' in str(database_role).upper():
                replication_state = 'PRIMARY'
            else:
                replication_state = str(database_role)
        else:
            replication_state = 'SINGLE'

        # Health summary
        context['memory'] = memory or None
        context['health_summary'] = {
            'uptime': uptime_str,
            'last_restart': last_restart,
            'host_name': host_name,
            'version': version,
            'database_name': database_name,
            'database_role': database_role,
            'open_mode': open_mode,
            'replication_state': replication_state,
            'connection_usage_pct': connection_usage_pct,
            'cache_usage_pct': cache_usage_pct,
            'total_schemas': total_schemas,
            'total_tables': total_tables,
            'total_size_mb': context.get('total_size_mb'),
            'total_size_gb': context.get('total_size_gb'),
            'current_sessions': current_sessions,
            'max_sessions': max_sessions,
        }
        context['success_msg'] = 'Connection successful!'

        # Chart data
        try:
            session_status_counts = {}
            for s in context['process_list']:
                st = str(s.get('STATUS') or s.get('status') or 'UNKNOWN')
                session_status_counts[st] = session_status_counts.get(st, 0) + 1
            chart_dict = {
                'connection_pct': connection_usage_pct,
                'cache_pct': cache_usage_pct,
                'db_sizes': [{'name': d['name'], 'size_mb': d['size_mb']} for d in context.get('databases', [])],
                'session_stats': {
                    'labels': list(session_status_counts.keys()),
                    'values': list(session_status_counts.values()),
                },
            }
            context['chart_data'] = json.dumps(chart_dict)
        except Exception:
            pass

        try:
            cur.close()
            db_conn.close()
        except Exception:
            pass

    except Exception as e:
        context['error'] = f'Error connecting to Oracle: {str(e)}'

    return render(request, 'oracle_dashboard_detail.html', context)


@login_required
def oracle_schema_tables(request, connection_id, schema_name):
    from django.shortcuts import get_object_or_404

    conn = get_object_or_404(OracleConnection, id=connection_id)
    context = {
        'connection': conn,
        'database_name': schema_name,
        'tables': [],
        'error': '',
    }

    try:
        import oracledb

        host = conn.host
        port = conn.port or 1521
        service_name = (conn.service_name or '').strip() or None
        sid = (conn.sid or '').strip() or None

        connect_kwargs = {
            'user': conn.username or None,
            'password': conn.password or None,
            'host': host,
            'port': port,
            'timeout': 5,
        }
        if service_name:
            connect_kwargs['service_name'] = service_name
        if sid and not service_name:
            connect_kwargs['sid'] = sid

        db_conn = oracledb.connect(**connect_kwargs)
        cur = db_conn.cursor()
        try:
            cur.execute(
                """
                SELECT t.owner, t.table_name, t.tablespace_name,
                       t.num_rows,
                       ROUND(COALESCE(s.bytes, 0) / 1048576, 2) AS size_mb
                FROM dba_tables t
                LEFT JOIN dba_segments s
                  ON s.owner = t.owner AND s.segment_name = t.table_name
                WHERE t.owner = :schema
                ORDER BY size_mb DESC NULLS LAST, t.table_name
                """,
                schema=schema_name,
            )
        except Exception:
            cur.execute(
                """
                SELECT owner, table_name, tablespace_name,
                       num_rows,
                       NULL AS size_mb
                FROM all_tables
                WHERE owner = :schema
                ORDER BY table_name
                """,
                schema=schema_name,
            )

        for owner, table_name, tablespace_name, num_rows, size_mb in cur.fetchall() or []:
            context['tables'].append({
                'table_name': table_name,
                'tablespace_name': tablespace_name,
                'num_rows': num_rows,
                'size_mb': size_mb if size_mb is not None else 0,
            })

        try:
            cur.close()
            db_conn.close()
        except Exception:
            pass

    except Exception as e:
        context['error'] = str(e)

    return render(request, 'oracle_schema_tables.html', context)
