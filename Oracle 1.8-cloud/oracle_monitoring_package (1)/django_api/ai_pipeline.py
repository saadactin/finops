from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from typing import Dict, Iterable, Optional

import numpy as np
from django.db.models import Avg, Count, Max, Sum
from django.db.models.functions import TruncHour
from django.utils import timezone

from .models import (
    Agent,
    AgentMetric,
    MetricHourlyAgg,
    PredictionFeatureStore,
    PredictionOutput,
    SqlHourlyAgg,
    SqlPerformanceMetric,
    WaitSqlSample,
)


def _risk_level(max_db_cpu: float, max_host_cpu: float, max_sessions: float) -> str:
    if max_db_cpu >= 90 or max_host_cpu >= 90 or max_sessions >= 200:
        return "Critical"
    if max_db_cpu >= 70 or max_host_cpu >= 70 or max_sessions >= 100:
        return "Warning"
    return "Info"


def _aggregate_metric_hourly(agent: Agent, start_time):
    rows = (
        AgentMetric.objects.filter(agent_name=agent.agent_name, timestamp__gte=start_time)
        .annotate(hour_bucket=TruncHour("timestamp"))
        .values("hour_bucket")
        .annotate(
            samples=Count("id"),
            avg_host_cpu=Avg("host_cpu"),
            max_host_cpu=Max("host_cpu"),
            avg_db_cpu=Avg("db_cpu"),
            max_db_cpu=Max("db_cpu"),
            avg_active_sessions=Avg("active_sessions"),
            max_active_sessions=Max("active_sessions"),
            logical_reads_sum=Sum("logical_reads"),
        )
        .order_by("hour_bucket")
    )

    written = 0
    for row in rows:
        risk = _risk_level(
            float(row.get("max_db_cpu") or 0),
            float(row.get("max_host_cpu") or 0),
            float(row.get("max_active_sessions") or 0),
        )
        MetricHourlyAgg.objects.update_or_create(
            agent=agent,
            hour_bucket=row["hour_bucket"],
            defaults={
                "samples": int(row.get("samples") or 0),
                "avg_host_cpu": float(row.get("avg_host_cpu") or 0),
                "max_host_cpu": float(row.get("max_host_cpu") or 0),
                "avg_db_cpu": float(row.get("avg_db_cpu") or 0),
                "max_db_cpu": float(row.get("max_db_cpu") or 0),
                "avg_active_sessions": float(row.get("avg_active_sessions") or 0),
                "max_active_sessions": float(row.get("max_active_sessions") or 0),
                "logical_reads_sum": int(row.get("logical_reads_sum") or 0),
                "risk_level": risk,
            },
        )
        written += 1
    return written


def _aggregate_sql_hourly(agent: Agent, start_time):
    wait_rows = (
        WaitSqlSample.objects.filter(agent_name=agent.agent_name, timestamp__gte=start_time)
        .annotate(hour_bucket=TruncHour("timestamp"))
        .values("hour_bucket", "sql_id", "event")
        .annotate(total_sessions=Sum("session_count"))
        .order_by("hour_bucket", "sql_id", "-total_sessions")
    )
    top_wait_by_hour_sql: Dict[tuple, str] = {}
    for row in wait_rows:
        key = (row["hour_bucket"], row["sql_id"])
        if key not in top_wait_by_hour_sql:
            top_wait_by_hour_sql[key] = row.get("event") or ""

    sql_rows = list(
        SqlPerformanceMetric.objects.filter(agent_name=agent.agent_name, timestamp__gte=start_time)
        .annotate(hour_bucket=TruncHour("timestamp"))
        .values("hour_bucket", "sql_id")
        .annotate(
            samples=Count("id"),
            total_executions=Sum("executions_delta"),
            total_elapsed_micro=Sum("elapsed_time_delta"),
            total_cpu_micro=Sum("cpu_time_delta"),
            total_buffer_gets=Sum("buffer_gets_delta"),
            total_disk_reads=Sum("disk_reads_delta"),
            total_rows_processed=Sum("rows_processed_delta"),
        )
        .order_by("hour_bucket")
    )

    total_cpu_by_hour: Dict = defaultdict(float)
    for row in sql_rows:
        total_cpu_by_hour[row["hour_bucket"]] += float(row.get("total_cpu_micro") or 0)

    written = 0
    for row in sql_rows:
        hour_bucket = row["hour_bucket"]
        cpu_total = float(row.get("total_cpu_micro") or 0)
        cpu_share = (cpu_total / total_cpu_by_hour[hour_bucket] * 100.0) if total_cpu_by_hour[hour_bucket] else 0.0
        SqlHourlyAgg.objects.update_or_create(
            agent=agent,
            hour_bucket=hour_bucket,
            sql_id=row["sql_id"],
            defaults={
                "samples": int(row.get("samples") or 0),
                "total_executions": int(row.get("total_executions") or 0),
                "total_elapsed_micro": int(row.get("total_elapsed_micro") or 0),
                "total_cpu_micro": int(row.get("total_cpu_micro") or 0),
                "total_buffer_gets": int(row.get("total_buffer_gets") or 0),
                "total_disk_reads": int(row.get("total_disk_reads") or 0),
                "total_rows_processed": int(row.get("total_rows_processed") or 0),
                "cpu_share_pct": float(cpu_share),
                "dominant_wait_event": top_wait_by_hour_sql.get((hour_bucket, row["sql_id"]), ""),
            },
        )
        written += 1
    return written


def _build_feature_store(agent: Agent, start_time):
    metrics = list(
        MetricHourlyAgg.objects.filter(agent=agent, hour_bucket__gte=start_time).order_by("hour_bucket")
    )
    if not metrics:
        return 0

    top_wait_rows = (
        WaitSqlSample.objects.filter(agent_name=agent.agent_name, timestamp__gte=start_time)
        .annotate(hour_bucket=TruncHour("timestamp"))
        .values("hour_bucket", "event")
        .annotate(total_sessions=Sum("session_count"))
        .order_by("hour_bucket", "-total_sessions")
    )
    top_wait_by_hour: Dict = {}
    for row in top_wait_rows:
        hour_bucket = row["hour_bucket"]
        if hour_bucket not in top_wait_by_hour:
            top_wait_by_hour[hour_bucket] = {
                "event": row.get("event") or "",
                "sessions": int(row.get("total_sessions") or 0),
            }

    top_sql_rows = (
        SqlHourlyAgg.objects.filter(agent=agent, hour_bucket__gte=start_time)
        .values("hour_bucket", "sql_id", "cpu_share_pct", "total_cpu_micro")
        .order_by("hour_bucket", "-total_cpu_micro")
    )
    top_sql_by_hour: Dict = {}
    for row in top_sql_rows:
        hour_bucket = row["hour_bucket"]
        if hour_bucket not in top_sql_by_hour:
            top_sql_by_hour[hour_bucket] = {
                "sql_id": row.get("sql_id") or "",
                "cpu_share_pct": float(row.get("cpu_share_pct") or 0),
            }

    by_hour = {m.hour_bucket: m for m in metrics}
    written = 0
    for m in metrics:
        next_hour = m.hour_bucket + timedelta(hours=1)
        nxt = by_hour.get(next_hour)
        wait_info = top_wait_by_hour.get(m.hour_bucket, {})
        sql_info = top_sql_by_hour.get(m.hour_bucket, {})
        features = {
            "avg_host_cpu": float(m.avg_host_cpu or 0),
            "max_host_cpu": float(m.max_host_cpu or 0),
            "avg_db_cpu": float(m.avg_db_cpu or 0),
            "max_db_cpu": float(m.max_db_cpu or 0),
            "avg_active_sessions": float(m.avg_active_sessions or 0),
            "max_active_sessions": float(m.max_active_sessions or 0),
            "logical_reads_sum": int(m.logical_reads_sum or 0),
            "top_wait_event": wait_info.get("event", ""),
            "top_wait_sessions": int(wait_info.get("sessions", 0)),
            "top_sql_id": sql_info.get("sql_id", ""),
            "top_sql_cpu_share_pct": float(sql_info.get("cpu_share_pct", 0)),
        }
        PredictionFeatureStore.objects.update_or_create(
            agent=agent,
            feature_time=m.hour_bucket,
            defaults={
                "features": features,
                "risk_label": m.risk_level,
                "target_db_cpu_next": float(nxt.avg_db_cpu) if nxt else None,
                "target_host_cpu_next": float(nxt.avg_host_cpu) if nxt else None,
            },
        )
        written += 1
    return written


def _predict_series(values: Iterable[float], horizons: Iterable[int]):
    arr = np.array([float(v or 0) for v in values], dtype=float)
    n = len(arr)
    if n == 0:
        return {}

    if n >= 4:
        x = np.arange(n, dtype=float)
        slope, intercept = np.polyfit(x, arr, 1)
    else:
        slope, intercept = 0.0, float(arr[-1])

    recent = arr[-24:] if n >= 24 else arr
    std = float(np.std(recent)) if len(recent) > 1 else max(float(recent[-1]) * 0.1, 1.0)
    confidence = max(0.2, min(0.95, 1.0 / (1.0 + abs(slope) / (std + 1e-6))))

    result = {}
    for h in horizons:
        idx = (n - 1) + int(h)
        pred = max(0.0, float(intercept + slope * idx))
        band = max(1.0, std * 1.28)
        result[int(h)] = {
            "predicted": pred,
            "lower": max(0.0, pred - band),
            "upper": pred + band,
            "confidence": confidence,
            "slope": float(slope),
        }
    return result


def _write_predictions(agent: Agent):
    rows = list(MetricHourlyAgg.objects.filter(agent=agent).order_by("hour_bucket"))
    if len(rows) < 3:
        return 0

    basis = rows[-1].hour_bucket
    latest_feature = PredictionFeatureStore.objects.filter(agent=agent, feature_time=basis).first()
    drivers = []
    if latest_feature:
        f = latest_feature.features or {}
        drivers = [
            {"name": "Top SQL", "value": f.get("top_sql_id", "")},
            {"name": "Top SQL CPU Share %", "value": float(f.get("top_sql_cpu_share_pct", 0))},
            {"name": "Top Wait Event", "value": f.get("top_wait_event", "")},
            {"name": "Top Wait Sessions", "value": int(f.get("top_wait_sessions", 0))},
        ]

    horizons = [1, 2, 4, 8, 24]
    series_map = {
        "db_cpu": [r.avg_db_cpu for r in rows],
        "host_cpu": [r.avg_host_cpu for r in rows],
        "active_sessions": [r.avg_active_sessions for r in rows],
    }

    written = 0
    for metric_name, values in series_map.items():
        preds = _predict_series(values, horizons)
        for horizon, pred in preds.items():
            PredictionOutput.objects.update_or_create(
                agent=agent,
                basis_time=basis,
                metric_name=metric_name,
                horizon_hours=horizon,
                defaults={
                    "predicted_value": pred["predicted"],
                    "lower_bound": pred["lower"],
                    "upper_bound": pred["upper"],
                    "confidence": pred["confidence"],
                    "model_name": "linear_trend",
                    "model_version": "v1",
                    "drivers": drivers,
                },
            )
            written += 1
    return written


def run_ai_pipeline(agent_name: Optional[str] = None, lookback_hours: int = 24 * 14):
    start_time = timezone.now() - timedelta(hours=max(int(lookback_hours), 1))
    agents = Agent.objects.filter(db_type="Oracle")
    if agent_name:
        agents = agents.filter(agent_name=agent_name)

    summary = {
        "agents": 0,
        "hourly_metric_rows": 0,
        "hourly_sql_rows": 0,
        "feature_rows": 0,
        "prediction_rows": 0,
    }

    for agent in agents:
        summary["agents"] += 1
        summary["hourly_metric_rows"] += _aggregate_metric_hourly(agent, start_time)
        summary["hourly_sql_rows"] += _aggregate_sql_hourly(agent, start_time)
        summary["feature_rows"] += _build_feature_store(agent, start_time)
        summary["prediction_rows"] += _write_predictions(agent)

    return summary
