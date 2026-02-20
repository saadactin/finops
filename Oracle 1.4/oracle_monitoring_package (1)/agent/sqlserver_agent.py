import datetime
import os
import platform
import socket
import time

import psutil
import requests

try:
    import pyodbc
except Exception:
    pyodbc = None


# -------------------
# CONFIGURATION
# -------------------
API_URL = os.getenv("ACTMON_API_URL", "http://127.0.0.1:8000/monitor/agent-data/")
SQLSERVER_CONN_STR = os.getenv(
    "SQLSERVER_CONN_STR",
    "DRIVER={ODBC Driver 17 for SQL Server};SERVER=192.168.5.105;DATABASE=Desserts;UID=sa;PWD=root;TrustServerCertificate=yes;",
)
AGENT_NAME = os.getenv("ACTMON_AGENT_NAME", socket.gethostname() + "_sqlserver")
AGENT_VERSION = "1.0.0"
AGENT_ENVIRONMENT = os.getenv("AGENT_ENVIRONMENT", "Development")
AGENT_TOKEN = os.getenv("AGENT_TOKEN", "")
INTERVAL = int(os.getenv("ACTMON_INTERVAL_SEC", "60"))


def get_connection():
    if pyodbc is None:
        raise RuntimeError("pyodbc not installed. Install with: pip install pyodbc")
    return pyodbc.connect(SQLSERVER_CONN_STR, timeout=10)


def safe_one(conn, sql):
    cur = conn.cursor()
    try:
        cur.execute(sql)
        return cur.fetchone()
    except Exception:
        return None
    finally:
        cur.close()


def safe_many(conn, sql):
    cur = conn.cursor()
    try:
        cur.execute(sql)
        return cur.fetchall() or []
    except Exception:
        return []
    finally:
        cur.close()


def sql_id_from_hash(value):
    if value is None:
        return ""
    s = str(value).replace("0x", "").replace("0X", "")
    if len(s) < 13:
        s = (s + ("0" * 13))[:13]
    return s[:13]


def collect_host_metrics():
    net = psutil.net_io_counters()
    disk = psutil.disk_usage(os.path.abspath(os.sep))
    try:
        ip_addr = socket.gethostbyname(socket.gethostname())
    except Exception:
        ip_addr = ""
    return {
        "hostname": socket.gethostname(),
        "ip_address": ip_addr,
        "os_type": f"{platform.system()} {platform.release()}",
        "agent_version": AGENT_VERSION,
        "environment": AGENT_ENVIRONMENT,
        "host_cpu": float(psutil.cpu_percent()),
        "host_memory": float(psutil.virtual_memory().percent),
        "uptime": int(datetime.datetime.now().timestamp()),
        "disk_used_percent": float(disk.percent),
        "net_in_bytes": int(net.bytes_recv),
        "net_out_bytes": int(net.bytes_sent),
    }


def collect_core_metrics(conn, host_cpu):
    row = safe_one(
        conn,
        """
        SELECT
            (SELECT COUNT(*) FROM sys.dm_exec_sessions WHERE is_user_process = 1) AS active_sessions,
            (SELECT TOP 1 cntr_value
             FROM sys.dm_os_performance_counters
             WHERE counter_name = 'Page reads/sec') AS logical_reads
        """,
    )
    active_sessions = int(row[0]) if row and row[0] is not None else 0
    logical_reads = int(row[1]) if row and row[1] is not None else 0

    # SQL Server internal CPU % is not always accessible without elevated perms;
    # use host CPU as fallback for dashboard continuity.
    db_cpu = float(host_cpu or 0)
    return {
        "active_sessions": active_sessions,
        "db_cpu": db_cpu,
        "logical_reads": logical_reads,
    }


def collect_waits(conn, limit=20):
    rows = safe_many(
        conn,
        f"""
        SELECT TOP ({int(limit)})
            wait_type,
            waiting_tasks_count,
            wait_time_ms
        FROM sys.dm_os_wait_stats
        WHERE wait_type NOT LIKE 'SLEEP%'
          AND wait_type NOT LIKE 'BROKER_%'
        ORDER BY wait_time_ms DESC
        """,
    )
    out = []
    for r in rows:
        out.append(
            {
                "event": str(r[0] or ""),
                "wait_class": "SQLServer",
                "total_waits": int(r[1] or 0),
                "time_waited_micro": int(r[2] or 0) * 1000,
            }
        )
    return out


def collect_sql_metrics(conn, limit=20):
    rows = safe_many(
        conn,
        f"""
        SELECT TOP ({int(limit)})
            qs.query_hash,
            qs.plan_handle,
            DB_NAME(st.dbid) AS db_name,
            ISNULL(st.text, '') AS sql_text,
            qs.execution_count,
            qs.total_elapsed_time,
            qs.total_worker_time,
            qs.total_logical_reads,
            qs.total_physical_reads,
            qs.total_rows
        FROM sys.dm_exec_query_stats qs
        CROSS APPLY sys.dm_exec_sql_text(qs.sql_handle) st
        ORDER BY qs.total_worker_time DESC
        """,
    )
    out = []
    for r in rows:
        sql_id = sql_id_from_hash(r[0])
        out.append(
            {
                "sql_id": sql_id,
                "plan_hash_value": None,
                "parsing_schema_name": str(r[2] or ""),
                "module": "SQLServer",
                "sql_text": str(r[3] or ""),
                "executions_delta": int(r[4] or 0),
                "elapsed_time_delta": int(r[5] or 0),
                "cpu_time_delta": int(r[6] or 0),
                "buffer_gets_delta": int(r[7] or 0),
                "disk_reads_delta": int(r[8] or 0),
                "rows_processed_delta": int(r[9] or 0),
            }
        )
    return out


def collect_wait_sql_samples(conn, limit=40):
    rows = safe_many(
        conn,
        f"""
        SELECT TOP ({int(limit)})
            wt.wait_type,
            r.sql_handle,
            COUNT(*) AS session_count
        FROM sys.dm_os_waiting_tasks wt
        JOIN sys.dm_exec_requests r ON wt.session_id = r.session_id
        GROUP BY wt.wait_type, r.sql_handle
        ORDER BY COUNT(*) DESC
        """,
    )
    out = []
    for r in rows:
        sql_id = sql_id_from_hash(r[1]) if r[1] is not None else ""
        if not sql_id:
            continue
        out.append(
            {
                "event": str(r[0] or ""),
                "wait_class": "SQLServer",
                "sql_id": sql_id,
                "session_count": int(r[2] or 0),
            }
        )
    return out


def collect_sqlserver_snapshot(conn, host_metrics, core_metrics):
    now = datetime.datetime.now()
    ov = safe_one(
        conn,
        """
        SELECT
            @@SERVERNAME AS instance_name,
            CAST(SERVERPROPERTY('ProductVersion') AS NVARCHAR(128)) AS product_version,
            CAST(SERVERPROPERTY('Edition') AS NVARCHAR(128)) AS edition,
            sqlserver_start_time
        FROM sys.dm_os_sys_info
        """,
    )
    db_count = safe_one(conn, "SELECT COUNT(*) FROM sys.databases")
    db_count_val = int(db_count[0] or 0) if db_count else 0
    start_time = ov[3] if ov and len(ov) > 3 else None
    uptime = str(now - start_time) if start_time else "-"

    db_overview = {
        "instance_name": str(ov[0] or "") if ov else "",
        "product_version": str(ov[1] or "") if ov else "",
        "edition": str(ov[2] or "") if ov else "",
        "sqlserver_start_time": str(start_time) if start_time else "",
        "uptime": uptime,
        "database_count": db_count_val,
    }

    row = safe_one(
        conn,
        """
        SELECT
            (SELECT COUNT(*) FROM sys.dm_exec_sessions WHERE is_user_process = 1) AS total_sessions,
            (SELECT COUNT(*) FROM sys.dm_exec_requests) AS active_requests,
            (SELECT COUNT(*) FROM sys.dm_exec_requests WHERE blocking_session_id <> 0) AS blocked_requests,
            (SELECT COUNT(*) FROM sys.dm_exec_sessions WHERE is_user_process = 1 AND status = 'sleeping') AS sleeping_sessions
        """,
    )
    session_activity = {
        "total_sessions": int(row[0] or 0) if row else 0,
        "active_sessions": int(row[1] or 0) if row else 0,
        "blocked_sessions": int(row[2] or 0) if row else 0,
        "inactive_sessions": int(row[3] or 0) if row else 0,
    }

    files = safe_many(
        conn,
        """
        SELECT TOP 50
            DB_NAME(database_id) AS db_name,
            type_desc,
            size * 8 / 1024.0 AS size_mb
        FROM sys.master_files
        ORDER BY size DESC
        """,
    )
    storage_files = [
        {"database_name": str(r[0] or ""), "file_type": str(r[1] or ""), "size_mb": float(r[2] or 0.0)}
        for r in files
    ]
    storage_by_db_rows = safe_many(
        conn,
        """
        SELECT
            DB_NAME(database_id) AS db_name,
            SUM(size) * 8.0 / 1024.0 AS total_mb
        FROM sys.master_files
        GROUP BY database_id
        ORDER BY total_mb DESC
        """,
    )
    storage_by_db = [
        {
            "database_name": str(r[0] or ""),
            "total_mb": float(r[1] or 0.0),
        }
        for r in storage_by_db_rows
    ]

    waits = collect_waits(conn, limit=20)
    top_waits = sorted(waits, key=lambda x: x.get("time_waited_micro", 0), reverse=True)[:8]

    sql_metrics = collect_sql_metrics(conn, limit=20)
    top_sql = sorted(sql_metrics, key=lambda x: x.get("cpu_time_delta", 0), reverse=True)[:10]

    # Locks and blocking
    lock_row = safe_one(
        conn,
        """
        SELECT
            (SELECT COUNT(*) FROM sys.dm_tran_locks) AS lock_count,
            (SELECT COUNT(*) FROM sys.dm_exec_requests WHERE blocking_session_id <> 0) AS blocking_requests
        """,
    )
    locks_contention = {
        "current_locks": int(lock_row[0] or 0) if lock_row else 0,
        "blocking_locks": int(lock_row[1] or 0) if lock_row else 0,
    }

    blocking_rows = safe_many(
        conn,
        """
        SELECT TOP 20
            session_id,
            blocking_session_id,
            wait_type,
            wait_time,
            DB_NAME(database_id) AS db_name
        FROM sys.dm_exec_requests
        WHERE blocking_session_id <> 0
        ORDER BY wait_time DESC
        """,
    )
    locks_contention["blocking_tree"] = [
        {
            "session_id": int(r[0] or 0),
            "blocking_session_id": int(r[1] or 0),
            "wait_type": str(r[2] or ""),
            "wait_time_ms": int(r[3] or 0),
            "database_name": str(r[4] or ""),
        }
        for r in blocking_rows
    ]

    # Background/service monitoring in SQL Server terms
    svc_rows = safe_many(
        conn,
        """
        SELECT servicename, startup_type_desc, status_desc, last_startup_time
        FROM sys.dm_server_services
        """,
    )
    background_process = {
        "services": [
            {
                "name": str(r[0] or ""),
                "startup_type": str(r[1] or ""),
                "status": str(r[2] or ""),
                "last_startup_time": str(r[3]) if r[3] is not None else "",
            }
            for r in svc_rows
        ]
    }

    # Data Guard equivalent (Always On AG)
    ag_rows = safe_many(
        conn,
        """
        SELECT
            ag.name,
            ars.role_desc,
            ars.synchronization_health_desc
        FROM sys.availability_groups ag
        JOIN sys.dm_hadr_availability_replica_states ars
          ON ag.group_id = ars.group_id
        """,
    )
    dataguard = {
        "always_on_groups": [
            {
                "group_name": str(r[0] or ""),
                "role": str(r[1] or ""),
                "sync_health": str(r[2] or ""),
            }
            for r in ag_rows
        ]
    }

    # Redo/Archive equivalent: log usage and flush
    log_space = safe_many(conn, "DBCC SQLPERF(LOGSPACE)")
    redo_archive = {
        "log_space": [
            {
                "database_name": str(r[0] or ""),
                "log_size_mb": float(r[1] or 0),
                "log_used_pct": float(r[2] or 0),
                "status": int(r[3] or 0),
            }
            for r in log_space
        ]
    }

    # Backup monitoring (SQL Server specific)
    bkp = safe_one(
        conn,
        """
        SELECT TOP 1
            database_name,
            type,
            backup_start_date,
            backup_finish_date,
            backup_size
        FROM msdb.dbo.backupset
        ORDER BY backup_finish_date DESC
        """,
    )
    backup_info = {
        "last_backup_db": str(bkp[0] or "") if bkp else "",
        "last_backup_type": str(bkp[1] or "") if bkp else "",
        "last_backup_start": str(bkp[2]) if bkp and bkp[2] is not None else "",
        "last_backup_end": str(bkp[3]) if bkp and bkp[3] is not None else "",
        "last_backup_size_bytes": int(bkp[4] or 0) if bkp else 0,
        "last_backup_status": "COMPLETED" if bkp else "UNKNOWN",
    }

    # Security monitoring (SQL Server specific)
    sec_row = safe_one(
        conn,
        """
        SELECT
            (SELECT COUNT(*) FROM sys.sql_logins WHERE is_disabled = 1) AS disabled_logins,
            (SELECT COUNT(*) FROM sys.sql_logins WHERE is_policy_checked = 0) AS no_policy_logins
        """,
    )
    security = {
        "disabled_logins": int(sec_row[0] or 0) if sec_row else 0,
        "no_policy_logins": int(sec_row[1] or 0) if sec_row else 0,
        "failed_login_24h": 0,  # requires error-log access on many systems
        "locked_accounts": int(sec_row[0] or 0) if sec_row else 0,
    }

    # Alerts/incidents
    db_state_rows = safe_many(
        conn,
        """
        SELECT name, state_desc, recovery_model_desc
        FROM sys.databases
        ORDER BY name
        """,
    )
    recent_alerts = []
    for r in db_state_rows:
        if str(r[1] or "").upper() not in ("ONLINE",):
            recent_alerts.append(f"Database {r[0]} state is {r[1]}")

    # SQL Agent job failures in last 24h
    failed_jobs = safe_one(
        conn,
        """
        SELECT COUNT(*)
        FROM msdb.dbo.sysjobhistory
        WHERE run_status = 0
          AND msdb.dbo.agent_datetime(run_date, run_time) >= DATEADD(hour, -24, GETDATE())
        """,
    )
    job_failures_24h = int(failed_jobs[0] or 0) if failed_jobs else 0
    if job_failures_24h > 0:
        recent_alerts.append(f"{job_failures_24h} SQL Agent job failure(s) in last 24h")

    alerts = {
        "recent_alerts": recent_alerts,
        "job_failures_24h": job_failures_24h,
    }

    # Configuration drift
    cfg_rows = safe_many(
        conn,
        """
        SELECT name, value, value_in_use
        FROM sys.configurations
        WHERE value <> value_in_use
        ORDER BY name
        """,
    )
    configuration = {
        "non_default_parameters": [
            {"name": str(r[0] or ""), "value": f"{r[1]} (in_use={r[2]})"}
            for r in cfg_rows
        ]
    }

    # Resource utilization refinements
    mem_row = safe_one(
        conn,
        """
        SELECT
            (SELECT TOP 1 cntr_value FROM sys.dm_os_performance_counters WHERE counter_name = 'Total Server Memory (KB)') AS total_mem_kb,
            (SELECT TOP 1 cntr_value FROM sys.dm_os_performance_counters WHERE counter_name = 'Target Server Memory (KB)') AS target_mem_kb,
            (SELECT TOP 1 cntr_value FROM sys.dm_os_performance_counters WHERE counter_name = 'Page life expectancy') AS ple
        """,
    )
    resource_utilization = {
        "host_cpu_usage_pct": float(host_metrics["host_cpu"]),
        "db_cpu_pct": float(core_metrics["db_cpu"]),
        "memory_pct": float(host_metrics["host_memory"]),
        "logical_reads_sec": int(core_metrics["logical_reads"]),
        "sql_total_memory_kb": int(mem_row[0] or 0) if mem_row else 0,
        "sql_target_memory_kb": int(mem_row[1] or 0) if mem_row else 0,
        "page_life_expectancy": int(mem_row[2] or 0) if mem_row else 0,
    }

    health_score = 100.0
    if float(core_metrics["db_cpu"]) > 90:
        health_score -= 25
    elif float(core_metrics["db_cpu"]) > 70:
        health_score -= 12
    if float(host_metrics["host_memory"]) > 85:
        health_score -= 15
    if int(core_metrics["active_sessions"]) > 200:
        health_score -= 15
    if int(session_activity["blocked_sessions"]) > 0:
        health_score -= 10
    if int(locks_contention["blocking_locks"]) > 0:
        health_score -= 8
    if backup_info["last_backup_status"] != "COMPLETED":
        health_score -= 10
    if job_failures_24h > 0:
        health_score -= 8
    health_score = max(0.0, min(100.0, health_score))

    return {
        "db_overview": db_overview,
        "resource_utilization": resource_utilization,
        "session_activity": session_activity,
        "sql_performance": {"top_sql": top_sql},
        "waits": {"top_waits": top_waits},
        "storage": {"files": storage_files, "databases": storage_by_db},
        "dataguard": dataguard,
        "locks_contention": locks_contention,
        "background_process": background_process,
        "redo_archive": redo_archive,
        "backup_sqlserver": backup_info,
        "security": security,
        "alerts": alerts,
        "configuration": configuration,
        "health_score": health_score,
    }


def collect_top_processes(limit=10):
    rows = []
    for p in psutil.process_iter(attrs=["pid", "name"]):
        try:
            rows.append(
                {
                    "pid": int(p.info.get("pid") or 0),
                    "name": str(p.info.get("name") or ""),
                    "cpu_percent": float(p.cpu_percent(interval=0) or 0),
                    "memory_percent": float(p.memory_percent() or 0),
                }
            )
        except Exception:
            continue
    rows.sort(key=lambda x: (x["cpu_percent"], x["memory_percent"]), reverse=True)
    return rows[:limit]


def send_payload(payload):
    headers = {}
    if AGENT_TOKEN:
        headers["X-Agent-Token"] = AGENT_TOKEN
    res = requests.post(API_URL, json=payload, headers=headers, timeout=20)
    res.raise_for_status()


def run():
    print(f"ActMon SQL Server agent started for {AGENT_NAME}")
    while True:
        conn = None
        try:
            host = collect_host_metrics()
            conn = get_connection()
            core = collect_core_metrics(conn, host_cpu=host["host_cpu"])
            sql_metrics = collect_sql_metrics(conn, limit=20)
            waits = collect_waits(conn, limit=20)
            wait_sql = collect_wait_sql_samples(conn, limit=40)
            snapshot = collect_sqlserver_snapshot(conn, host, core)

            payload = {
                "agent_name": AGENT_NAME,
                "db_type": "SQLServer",
                "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "active_sessions": int(core["active_sessions"]),
                "db_cpu": float(core["db_cpu"]),
                "logical_reads": int(core["logical_reads"]),
                "host_cpu": float(host["host_cpu"]),
                "host_memory": float(host["host_memory"]),
                "uptime": int(host["uptime"]),
                "hostname": host["hostname"],
                "ip_address": host["ip_address"],
                "os_type": host["os_type"],
                "agent_version": host["agent_version"],
                "environment": host["environment"],
                "disk_used_percent": float(host["disk_used_percent"]),
                "net_in_bytes": int(host["net_in_bytes"]),
                "net_out_bytes": int(host["net_out_bytes"]),
                "wait_events": waits,
                "sql_metrics": sql_metrics,
                "wait_sql_samples": wait_sql,
                "sqlserver_snapshot": snapshot,
                "process_samples": collect_top_processes(10),
                "service_status": [],
                "instance_metrics": [
                    {
                        "instance_name": snapshot.get("db_overview", {}).get("instance_name", "sqlserver_instance"),
                        "instance_type": "Custom",
                        "status": "Running",
                        "restart_count": 0,
                        "cpu_percent": float(host["host_cpu"]),
                        "memory_percent": float(host["host_memory"]),
                    }
                ],
            }
            send_payload(payload)
            print(f"[{datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] Sent SQL Server metrics successfully")
        except Exception as e:
            print(f"Error sending SQL Server metrics: {e}")
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
        time.sleep(INTERVAL)


if __name__ == "__main__":
    run()
