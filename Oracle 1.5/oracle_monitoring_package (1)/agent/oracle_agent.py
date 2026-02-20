

import oracledb
import requests
import psutil
import socket
import datetime
import time
import os
import platform

# -------------------
# CONFIGURATION
# -------------------
API_URL = "http://192.168.5.62:8000/monitor/agent-data/"
DB_USER = "apps"
DB_PASS = "new2world"
DB_DSN  = "192.168.101.53:1530/ebs_DEV"
DEFAULT_ORACLE_CLIENT_LIB_DIR = r"C:\DBA Panels\DBA Panel\DBA Panel\instantclient-basic-windows.x64-19.9.0.0.0dbru\instantclient_19_9"

AGENT_NAME = socket.gethostname()
AGENT_VERSION = "1.0.0"
AGENT_ENVIRONMENT = os.getenv("AGENT_ENVIRONMENT", "Development")
AGENT_TOKEN = os.getenv("AGENT_TOKEN", "")
INTERVAL = 60   # seconds


def configure_oracle_client():
    lib_dir = os.getenv("ORACLE_CLIENT_LIB_DIR")
    if not lib_dir:
        lib_dir = DEFAULT_ORACLE_CLIENT_LIB_DIR
        print(f"ORACLE_CLIENT_LIB_DIR not set; trying default path: {lib_dir}")

    try:
        oracledb.init_oracle_client(lib_dir=lib_dir)
        print(f"Oracle mode: thick (client loaded from {lib_dir})")
    except Exception as e:
        print(f"Oracle client init failed; continuing in thin mode: {e}")


def get_connection():
    return oracledb.connect(
        user=DB_USER,
        password=DB_PASS,
        dsn=DB_DSN
    )


def is_dpy_3015_error(err):
    return "DPY-3015" in str(err)


def print_dpy_3015_guidance():
    print("Detected DPY-3015: account password verifier is unsupported in Thin mode.")
    print("This agent can still run with python-oracledb in Thick mode.")
    print("")
    print("Windows setup:")
    print('1) Install Oracle Instant Client (64-bit).')
    print('2) Set env var to the Instant Client directory (contains oci.dll):')
    print('   setx ORACLE_CLIENT_LIB_DIR "C:\\oracle\\instantclient_21_13"')
    print("3) Open a new terminal and run the agent again.")
    print("")
    print("Alternative: ask DBA to reset/upgrade the database user password verifier")
    print("to a modern verifier so Thin mode can authenticate.")


def collect_oracle_metrics(conn):
    cursor = conn.cursor()
    try:
        cursor.execute("SELECT COUNT(*) FROM V$SESSION WHERE STATUS='ACTIVE'")
        row = cursor.fetchone()
        sessions = row[0] if row else 0

        # DB CPU % preferred from v$sysmetric ratio; fallback to v$sys_time_model ratio.
        cpu = 0.0
        cursor.execute("""
            SELECT value
            FROM (
                SELECT value, end_time,
                       ROW_NUMBER() OVER (ORDER BY end_time DESC) rn
                FROM v$sysmetric
                WHERE metric_name = 'Database CPU Time Ratio'
            )
            WHERE rn = 1
        """)
        row = cursor.fetchone()
        if row and row[0] is not None:
            cpu = float(row[0] or 0)
        else:
            cursor.execute("""
                SELECT
                    (SELECT value FROM v$sys_time_model WHERE stat_name='DB CPU') AS db_cpu,
                    (SELECT value FROM v$sys_time_model WHERE stat_name='DB time') AS db_time
                FROM dual
            """)
            row = cursor.fetchone()
            if row and row[1]:
                cpu = (float(row[0] or 0) / float(row[1])) * 100.0

        cursor.execute("""
            SELECT VALUE FROM V$SYSSTAT
            WHERE NAME='session logical reads'
        """)
        row = cursor.fetchone()
        logical_reads = row[0] if row else 0

        return {
            "active_sessions": sessions,
            "db_cpu": cpu,
            "logical_reads": logical_reads
        }
    finally:
        cursor.close()


def collect_host_metrics():
    net = psutil.net_io_counters()
    disks = psutil.disk_usage(os.path.abspath(os.sep))
    try:
        ip_address = socket.gethostbyname(socket.gethostname())
    except Exception:
        ip_address = ""

    return {
        "hostname": socket.gethostname(),
        "ip_address": ip_address,
        "os_type": f"{platform.system()} {platform.release()}",
        "agent_version": AGENT_VERSION,
        "environment": AGENT_ENVIRONMENT,
        "host_cpu": psutil.cpu_percent(),
        "host_memory": psutil.virtual_memory().percent,
        "uptime": int(datetime.datetime.now().timestamp()),
        "disk_used_percent": float(disks.percent),
        "net_in_bytes": int(net.bytes_recv),
        "net_out_bytes": int(net.bytes_sent),
    }


def collect_top_processes(limit=10):
    rows = []
    for p in psutil.process_iter(attrs=["pid", "name"]):
        try:
            cpu = p.cpu_percent(interval=0)
            mem = p.memory_percent()
            rows.append({
                "pid": int(p.info.get("pid") or 0),
                "name": str(p.info.get("name") or ""),
                "cpu_percent": float(cpu or 0),
                "memory_percent": float(mem or 0),
            })
        except Exception:
            continue
    rows.sort(key=lambda x: (x["cpu_percent"], x["memory_percent"]), reverse=True)
    return rows[:limit]


def collect_services(limit=20):
    services = []
    if hasattr(psutil, "win_service_iter"):
        try:
            for svc in psutil.win_service_iter():
                try:
                    info = svc.as_dict()
                    services.append({
                        "service_name": info.get("name") or "",
                        "status": "Running" if str(info.get("status", "")).lower() == "running" else "Stopped",
                        "restart_count": 0,
                        "auto_restart_enabled": False,
                    })
                except Exception:
                    continue
        except Exception:
            pass
    return services[:limit]


def collect_instance_metrics(oracle_snapshot):
    db = oracle_snapshot.get("db_overview", {}) if oracle_snapshot else {}
    if not db:
        return []
    status = "Running" if (db.get("open_mode") or "").upper() in ("READ WRITE", "READ ONLY") else "Down"
    return [{
        "instance_name": db.get("instance_name") or "oracle_instance",
        "instance_type": "Oracle",
        "status": status,
        "restart_count": 0,
        "cpu_percent": float((oracle_snapshot.get("resource_utilization", {}) or {}).get("host_cpu_usage_pct", 0)),
        "memory_percent": float(0),
    }]


def collect_wait_events(conn, limit=15):
    cursor = conn.cursor()
    try:
        cursor.execute(f"""
            SELECT * FROM (
                SELECT event, wait_class, total_waits, time_waited_micro
                FROM v$system_event
                WHERE wait_class <> 'Idle'
                ORDER BY time_waited_micro DESC
            ) WHERE ROWNUM <= {int(limit)}
        """)
        rows = cursor.fetchall() or []
        return [
            {
                "event": row[0],
                "wait_class": row[1],
                "total_waits": int(row[2] or 0),
                "time_waited_micro": int(row[3] or 0),
            }
            for row in rows
            if row and row[0]
        ]
    finally:
        cursor.close()


def collect_sql_metrics(conn, limit=20):
    cursor = conn.cursor()
    try:
        try:
            cursor.execute(f"""
                SELECT * FROM (
                    SELECT
                        s.sql_id,
                        s.plan_hash_value,
                        NVL(a.parsing_schema_name, '') AS parsing_schema_name,
                        NVL(a.module, '') AS module,
                        NVL(a.sql_text, '') AS sql_text,
                        s.executions_delta,
                        s.elapsed_time_delta,
                        s.cpu_time_delta,
                        s.buffer_gets_delta,
                        s.disk_reads_delta,
                        s.rows_processed_delta
                    FROM v$sqlstats s
                    LEFT JOIN v$sqlarea a ON a.sql_id = s.sql_id
                    WHERE s.sql_id IS NOT NULL
                      AND (s.cpu_time_delta > 0 OR s.elapsed_time_delta > 0 OR s.buffer_gets_delta > 0)
                    ORDER BY s.cpu_time_delta DESC, s.elapsed_time_delta DESC
                ) WHERE ROWNUM <= {int(limit)}
            """)
        except Exception:
            # Compatibility fallback for DB versions where columns are named DELTA_*
            cursor.execute(f"""
                SELECT * FROM (
                    SELECT
                        s.sql_id,
                        s.plan_hash_value,
                        NVL(a.parsing_schema_name, '') AS parsing_schema_name,
                        NVL(a.module, '') AS module,
                        NVL(a.sql_text, '') AS sql_text,
                        s.delta_execution_count AS executions_delta,
                        s.delta_elapsed_time AS elapsed_time_delta,
                        s.delta_cpu_time AS cpu_time_delta,
                        s.delta_buffer_gets AS buffer_gets_delta,
                        s.delta_disk_reads AS disk_reads_delta,
                        s.delta_rows_processed AS rows_processed_delta
                    FROM v$sqlstats s
                    LEFT JOIN v$sqlarea a ON a.sql_id = s.sql_id
                    WHERE s.sql_id IS NOT NULL
                      AND (s.delta_cpu_time > 0 OR s.delta_elapsed_time > 0 OR s.delta_buffer_gets > 0)
                    ORDER BY s.delta_cpu_time DESC, s.delta_elapsed_time DESC
                ) WHERE ROWNUM <= {int(limit)}
            """)
        rows = cursor.fetchall() or []
        return [
            {
                "sql_id": row[0],
                "plan_hash_value": int(row[1]) if row[1] is not None else None,
                "parsing_schema_name": row[2] or "",
                "module": row[3] or "",
                "sql_text": row[4] or "",
                "executions_delta": int(row[5] or 0),
                "elapsed_time_delta": int(row[6] or 0),
                "cpu_time_delta": int(row[7] or 0),
                "buffer_gets_delta": int(row[8] or 0),
                "disk_reads_delta": int(row[9] or 0),
                "rows_processed_delta": int(row[10] or 0),
            }
            for row in rows
            if row and row[0]
        ]
    finally:
        cursor.close()


def collect_wait_sql_samples(conn, limit=50):
    cursor = conn.cursor()
    try:
        cursor.execute(f"""
            SELECT * FROM (
                SELECT
                    event,
                    wait_class,
                    sql_id,
                    COUNT(*) AS session_count
                FROM v$session
                WHERE status = 'ACTIVE'
                  AND wait_class <> 'Idle'
                  AND event IS NOT NULL
                  AND sql_id IS NOT NULL
                GROUP BY event, wait_class, sql_id
                ORDER BY session_count DESC
            ) WHERE ROWNUM <= {int(limit)}
        """)
        rows = cursor.fetchall() or []
        return [
            {
                "event": row[0],
                "wait_class": row[1] or "",
                "sql_id": row[2],
                "session_count": int(row[3] or 0),
            }
            for row in rows
            if row and row[0] and row[2]
        ]
    finally:
        cursor.close()


def fetch_one(cursor, sql):
    cursor.execute(sql)
    row = cursor.fetchone()
    return row


def safe_query(conn, sql, many=False):
    cursor = conn.cursor()
    try:
        cursor.execute(sql)
        if many:
            return cursor.fetchall() or []
        return cursor.fetchone()
    except Exception:
        return [] if many else None
    finally:
        cursor.close()


def collect_db_overview(conn):
    row = safe_query(conn, """
        SELECT d.name, d.db_unique_name, i.instance_name, i.host_name, i.version,
               i.startup_time, d.open_mode, d.log_mode, d.database_role, d.cdb
        FROM v$database d CROSS JOIN v$instance i
    """)
    if not row:
        return {}
    startup = row[5]
    uptime = ""
    if startup:
        diff = datetime.datetime.now() - startup
        uptime = str(diff).split(".")[0]
    return {
        "database_name": row[0] or "",
        "db_unique_name": row[1] or "",
        "instance_name": row[2] or "",
        "hostname": row[3] or "",
        "version": row[4] or "",
        "last_startup_time": startup.isoformat() if startup else "",
        "uptime": uptime,
        "open_mode": row[6] or "",
        "log_mode": row[7] or "",
        "database_role": row[8] or "",
        "cdb": row[9] or "",
    }


def collect_resource_utilization(conn, host_cpu_fallback=None):
    metrics = {}
    # Pick latest sample per metric to avoid stale/zero rows when group-specific rows are absent.
    rows = safe_query(conn, """
        SELECT metric_name, value
        FROM (
            SELECT metric_name,
                   value,
                   ROW_NUMBER() OVER (PARTITION BY metric_name ORDER BY end_time DESC) AS rn
            FROM v$sysmetric
            WHERE metric_name IN (
                'Host CPU Utilization (%)',
                'CPU Usage Per Sec',
                'Physical Reads Per Sec',
                'Physical Writes Per Sec',
                'Database Time Per Sec',
                'Executions Per Sec'
            )
        )
        WHERE rn = 1
    """, many=True)
    for r in rows:
        metrics[r[0]] = float(r[1] or 0)

    # Fallback for DB CPU/sec from time model if v$sysmetric CPU Usage Per Sec is missing/zero.
    if float(metrics.get("CPU Usage Per Sec", 0) or 0) <= 0:
        cpu_tm_row = safe_query(conn, "SELECT value FROM v$sys_time_model WHERE stat_name='DB CPU'")
        up_row = safe_query(conn, "SELECT (SYSDATE - startup_time) * 86400 FROM v$instance")
        if cpu_tm_row and up_row and float(up_row[0] or 0) > 0:
            metrics["CPU Usage Per Sec"] = float(cpu_tm_row[0] or 0) / float(up_row[0])

    host_cpu_metric = float(metrics.get("Host CPU Utilization (%)", 0) or 0)
    if host_cpu_metric <= 0 and host_cpu_fallback is not None:
        host_cpu_metric = float(host_cpu_fallback)

    # Robust SGA size: prefer v$sga total, fallback to v$sgainfo sum.
    sga_row = safe_query(conn, "SELECT SUM(value) FROM v$sga")
    if not sga_row or int(sga_row[0] or 0) <= 0:
        sga_row = safe_query(conn, "SELECT SUM(value) FROM v$sgainfo")

    pga_row = safe_query(conn, "SELECT value FROM v$pgastat WHERE name='total PGA allocated'")
    bchr_row = safe_query(conn, """
        SELECT (1 - (phy.value / (cur.value + con.value))) * 100
        FROM v$sysstat cur, v$sysstat con, v$sysstat phy
        WHERE cur.name='db block gets'
          AND con.name='consistent gets'
          AND phy.name='physical reads'
    """)
    return {
        "host_cpu_usage_pct": host_cpu_metric,
        "db_cpu_per_sec": float(metrics.get("CPU Usage Per Sec", 0) or 0),
        "physical_reads_per_sec": float(metrics.get("Physical Reads Per Sec", 0) or 0),
        "physical_writes_per_sec": float(metrics.get("Physical Writes Per Sec", 0) or 0),
        "db_time_per_sec": float(metrics.get("Database Time Per Sec", 0) or 0),
        "executions_per_sec": float(metrics.get("Executions Per Sec", 0) or 0),
        "sga_bytes": int(sga_row[0] or 0) if sga_row else 0,
        "pga_bytes": int(pga_row[0] or 0) if pga_row else 0,
        "buffer_cache_hit_ratio": float(bchr_row[0] or 0) if bchr_row else 0,
    }


def collect_session_activity(conn):
    counts = safe_query(conn, """
        SELECT
            COUNT(*) total_sessions,
            SUM(CASE WHEN status='ACTIVE' THEN 1 ELSE 0 END) active_sessions,
            SUM(CASE WHEN status='INACTIVE' THEN 1 ELSE 0 END) inactive_sessions,
            SUM(CASE WHEN blocking_session IS NOT NULL THEN 1 ELSE 0 END) blocked_sessions
        FROM v$session
        WHERE type='USER'
    """)
    wait_rows = safe_query(conn, """
        SELECT wait_class, COUNT(*)
        FROM v$session
        WHERE status='ACTIVE' AND wait_class <> 'Idle'
        GROUP BY wait_class
    """, many=True)
    waits = {r[0]: int(r[1] or 0) for r in wait_rows}
    return {
        "total_sessions": int(counts[0] or 0) if counts else 0,
        "active_sessions": int(counts[1] or 0) if counts else 0,
        "inactive_sessions": int(counts[2] or 0) if counts else 0,
        "blocked_sessions": int(counts[3] or 0) if counts else 0,
        "wait_class_breakdown": waits,
    }


def collect_tablespace_storage(conn):
    rows = safe_query(conn, """
        SELECT tablespace_name, used_percent, tablespace_size, used_space
        FROM dba_tablespace_usage_metrics
    """, many=True)
    return {
        "tablespaces": [
            {
                "tablespace_name": r[0],
                "used_percent": float(r[1] or 0),
                "tablespace_size_mb": float(r[2] or 0),
                "used_space_mb": float(r[3] or 0),
            }
            for r in rows
        ]
    }


def collect_dataguard(conn):
    role_row = safe_query(conn, "SELECT database_role FROM v$database")
    lag_rows = safe_query(conn, "SELECT name, value FROM v$dataguard_stats", many=True)
    lags = {}
    for r in lag_rows:
        lags[r[0]] = r[1]
    return {
        "role": role_row[0] if role_row else "",
        "transport_lag": lags.get("transport lag", ""),
        "apply_lag": lags.get("apply lag", ""),
    }


def collect_locks_contention(conn):
    lock_count = safe_query(conn, "SELECT COUNT(*) FROM v$lock WHERE block > 0")
    return {"blocking_locks": int(lock_count[0] or 0) if lock_count else 0}


def collect_background_process(conn):
    rows = safe_query(conn, """
        SELECT pname, SUM(CASE WHEN paddr IS NOT NULL THEN 1 ELSE 0 END) running_count
        FROM v$bgprocess
        WHERE pname IN ('DBW0','LGWR','SMON','PMON','MMON')
        GROUP BY pname
    """, many=True)
    return {"processes": [{"name": r[0], "running_count": int(r[1] or 0)} for r in rows]}


def collect_redo_archive(conn):
    redo_row = safe_query(conn, "SELECT value FROM v$sysstat WHERE name='redo size'")
    fra_row = safe_query(conn, "SELECT space_used, space_limit FROM v$recovery_file_dest")
    fra_pct = 0
    if fra_row and fra_row[1]:
        fra_pct = (float(fra_row[0] or 0) / float(fra_row[1])) * 100
    return {
        "redo_size_total": int(redo_row[0] or 0) if redo_row else 0,
        "fra_usage_pct": fra_pct,
    }


def collect_backup_rman(conn):
    row = safe_query(conn, """
        SELECT status, start_time, end_time, input_bytes_display
        FROM (
            SELECT status, start_time, end_time, input_bytes_display
            FROM v$rman_backup_job_details
            ORDER BY start_time DESC
        ) WHERE ROWNUM = 1
    """)
    return {
        "last_backup_status": row[0] if row else "",
        "last_backup_start": row[1].isoformat() if row and row[1] else "",
        "last_backup_end": row[2].isoformat() if row and row[2] else "",
        "last_backup_size": row[3] if row else "",
    }


def collect_security(conn):
    failed = safe_query(conn, "SELECT COUNT(*) FROM dba_audit_session WHERE returncode != 0 AND timestamp > SYSDATE - 1")
    locked = safe_query(conn, "SELECT COUNT(*) FROM dba_users WHERE account_status LIKE 'LOCKED%'")
    return {
        "failed_login_24h": int(failed[0] or 0) if failed else 0,
        "locked_accounts": int(locked[0] or 0) if locked else 0,
    }


def collect_alerts(conn):
    rows = safe_query(conn, """
        SELECT message_text
        FROM (
            SELECT message_text
            FROM v$diag_alert_ext
            WHERE originating_timestamp > SYSTIMESTAMP - INTERVAL '24' HOUR
            ORDER BY originating_timestamp DESC
        ) WHERE ROWNUM <= 20
    """, many=True)
    return {
        "recent_alerts": [r[0] for r in rows if r and r[0]]
    }


def collect_configuration(conn):
    rows = safe_query(conn, """
        SELECT name, value
        FROM v$parameter
        WHERE isdefault = 'FALSE'
          AND name IN ('optimizer_mode', 'parallel_max_servers', 'memory_target', 'sga_target', 'pga_aggregate_target', 'resource_manager_plan')
    """, many=True)
    return {"non_default_parameters": [{"name": r[0], "value": r[1]} for r in rows]}


def calculate_health_score(resource, session_activity, storage, redo_archive):
    score = 100.0
    cpu = float(resource.get("host_cpu_usage_pct", 0))
    sessions = float(session_activity.get("active_sessions", 0))
    fra = float(redo_archive.get("fra_usage_pct", 0))
    ts = storage.get("tablespaces", [])
    max_ts = max([float(t.get("used_percent", 0)) for t in ts], default=0)

    if cpu > 90:
        score -= 25
    elif cpu > 75:
        score -= 10
    if sessions > 150:
        score -= 20
    elif sessions > 80:
        score -= 10
    if max_ts > 90:
        score -= 25
    elif max_ts > 80:
        score -= 10
    if fra > 90:
        score -= 20
    elif fra > 80:
        score -= 8
    return max(score, 0.0)


def collect_oracle_snapshot(conn, host_cpu_fallback=None):
    db_overview = collect_db_overview(conn)
    resource = collect_resource_utilization(conn, host_cpu_fallback=host_cpu_fallback)
    session_activity = collect_session_activity(conn)
    tablespace = collect_tablespace_storage(conn)
    dataguard = collect_dataguard(conn)
    locks = collect_locks_contention(conn)
    background = collect_background_process(conn)
    redo = collect_redo_archive(conn)
    backup = collect_backup_rman(conn)
    security = collect_security(conn)
    alerts = collect_alerts(conn)
    config = collect_configuration(conn)
    health_score = calculate_health_score(resource, session_activity, tablespace, redo)
    return {
        "db_overview": db_overview,
        "resource_utilization": resource,
        "session_activity": session_activity,
        "sql_performance": {},
        "tablespace_storage": tablespace,
        "dataguard": dataguard,
        "locks_contention": locks,
        "background_process": background,
        "redo_archive": redo,
        "backup_rman": backup,
        "security": security,
        "alerts": alerts,
        "configuration": config,
        "health_score": health_score,
    }


def send_to_api(data):
    try:
        headers = {}
        if AGENT_TOKEN:
            headers["X-Agent-Token"] = AGENT_TOKEN
        response = requests.post(API_URL, json=data, timeout=10, headers=headers)
        print("Sent:", response.status_code)
    except Exception as e:
        print("API Error:", e)


def run_agent():
    configure_oracle_client()

    while True:
        conn = None
        try:
            conn = get_connection()
            oracle_data = collect_oracle_metrics(conn)
            try:
                wait_events = collect_wait_events(conn)
            except Exception as e:
                print("Wait event collection error:", e)
                wait_events = []

            try:
                sql_metrics = collect_sql_metrics(conn)
            except Exception as e:
                print("SQL metric collection error:", e)
                sql_metrics = []

            try:
                wait_sql_samples = collect_wait_sql_samples(conn)
            except Exception as e:
                print("Wait SQL sample collection error:", e)
                wait_sql_samples = []
            host_data = collect_host_metrics()
            try:
                oracle_snapshot = collect_oracle_snapshot(conn, host_cpu_fallback=host_data.get("host_cpu"))
            except Exception as e:
                print("Oracle snapshot collection error:", e)
                oracle_snapshot = {}

            payload = {
                "agent_name": AGENT_NAME,
                "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                **oracle_data,
                **host_data,
                "wait_events": wait_events,
                "sql_metrics": sql_metrics,
                "wait_sql_samples": wait_sql_samples,
                "oracle_snapshot": oracle_snapshot,
                "process_samples": collect_top_processes(limit=20),
                "service_status": collect_services(limit=30),
                "instance_metrics": collect_instance_metrics(oracle_snapshot),
            }

            send_to_api(payload)

        except Exception as e:
            if is_dpy_3015_error(e):
                print_dpy_3015_guidance()
                return
            print("Error:", e)
        finally:
            if conn:
                conn.close()

        time.sleep(INTERVAL)


if __name__ == "__main__":
    run_agent()
