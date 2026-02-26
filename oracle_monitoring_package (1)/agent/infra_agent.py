import datetime
import json
import os
import platform
import socket
import subprocess
import time

import psutil
import requests


# -------------------
# CONFIGURATION
# -------------------
API_BASE_URL = os.getenv("ACTMON_API_BASE_URL", "https://assetapi.actinsights.in:8443")
API_URL = os.getenv("ACTMON_API_URL", f"{API_BASE_URL}/agent-data")
LOGIN_URL = os.getenv("ACTMON_LOGIN_URL", f"{API_BASE_URL}/api/auth/login")
USERNAME = os.getenv("ACTMON_USERNAME", "actinsub@actin.co.in")
PASSWORD = os.getenv("ACTMON_PASSWORD", "Bx6!h6Sxd")

AGENT_NAME = os.getenv("ACTMON_AGENT_NAME", f"{socket.gethostname()}_infra")
AGENT_VERSION = os.getenv("ACTMON_AGENT_VERSION", "1.0.0")
AGENT_ENVIRONMENT = os.getenv("AGENT_ENVIRONMENT", "Development")
AGENT_TOKEN = os.getenv("AGENT_TOKEN", "")
INTERVAL = int(os.getenv("ACTMON_INTERVAL_SEC", "60"))
SERVICE_LIMIT = int(os.getenv("ACTMON_INFRA_SERVICE_LIMIT", "200"))
PROCESS_SAMPLE_LIMIT = int(os.getenv("ACTMON_INFRA_PROCESS_LIMIT", "30"))


def _safe_ip():
    try:
        return socket.gethostbyname(socket.gethostname())
    except Exception:
        return ""


def collect_host_metrics():
    net = psutil.net_io_counters()
    disk = psutil.disk_usage(os.path.abspath(os.sep))
    return {
        "hostname": socket.gethostname(),
        "ip_address": _safe_ip(),
        "os_type": f"{platform.system()} {platform.release()}",
        "agent_version": AGENT_VERSION,
        "environment": AGENT_ENVIRONMENT,
        "host_cpu": float(psutil.cpu_percent(interval=0.2)),
        "host_memory": float(psutil.virtual_memory().percent),
        "uptime": int(datetime.datetime.now().timestamp()),
        "disk_used_percent": float(disk.percent),
        "net_in_bytes": int(net.bytes_recv),
        "net_out_bytes": int(net.bytes_sent),
    }


def collect_top_processes(limit=PROCESS_SAMPLE_LIMIT):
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
    return rows[: max(1, limit)]


def _collect_windows_services(limit):
    out = []
    if not hasattr(psutil, "win_service_iter"):
        return out
    try:
        for svc in psutil.win_service_iter():
            try:
                info = svc.as_dict()
                out.append(
                    {
                        "service_name": str(info.get("name") or ""),
                        "status": "Running" if str(info.get("status") or "").lower() == "running" else "Stopped",
                        "restart_count": 0,
                        "auto_restart_enabled": False,
                    }
                )
            except Exception:
                continue
    except Exception:
        return out
    return out[: max(1, limit)]


def _collect_linux_services(limit):
    out = []
    try:
        result = subprocess.run(
            ["systemctl", "list-units", "--type=service", "--all", "--no-pager", "--plain", "--no-legend"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        for line in (result.stdout or "").splitlines():
            parts = line.split()
            if not parts:
                continue
            unit = parts[0].strip()
            active = parts[2].strip().lower() if len(parts) >= 3 else ""
            out.append(
                {
                    "service_name": unit,
                    "status": "Running" if active == "active" else "Stopped",
                    "restart_count": 0,
                    "auto_restart_enabled": False,
                }
            )
            if len(out) >= limit:
                break
    except Exception:
        pass
    return out


def collect_service_status(limit=SERVICE_LIMIT):
    if platform.system().lower() == "windows":
        return _collect_windows_services(limit)
    return _collect_linux_services(limit)


def _detect_component_from_name(name):
    n = str(name or "").lower()
    if not n:
        return None
    if any(x in n for x in ["tomcat", "catalina"]):
        return ("application", "Tomcat")
    if any(x in n for x in ["sqlservr", "mssql", "sqlserver"]):
        return ("database", "SQLServer")
    if any(x in n for x in ["oracle", "tnslsnr", "ora_"]):
        return ("database", "Oracle")
    if any(x in n for x in ["mysqld", "mysql"]):
        return ("database", "MySQL")
    if any(x in n for x in ["postgres", "postmaster"]):
        return ("database", "PostgreSQL")
    if "java" in n:
        return ("application", "Java")
    return None


def collect_instance_metrics(processes, services):
    # Build deduped candidates from both process and service names.
    candidates = {}

    for p in processes:
        pname = str(p.get("name") or "").strip()
        comp = _detect_component_from_name(pname)
        if not comp:
            continue
        ctype, subtype = comp
        key = (ctype, subtype, pname.lower())
        if key not in candidates:
            candidates[key] = {
                "instance_name": pname,
                "instance_type": subtype if subtype in {"Oracle", "MySQL", "Tomcat"} else ("Application" if ctype == "application" else "Custom"),
                "status": "Running",
                "restart_count": 0,
                "cpu_percent": float(p.get("cpu_percent") or 0),
                "memory_percent": float(p.get("memory_percent") or 0),
            }

    for s in services:
        sname = str(s.get("service_name") or "").strip()
        comp = _detect_component_from_name(sname)
        if not comp:
            continue
        ctype, subtype = comp
        key = (ctype, subtype, sname.lower())
        status = str(s.get("status") or "Stopped")
        if key not in candidates:
            candidates[key] = {
                "instance_name": sname,
                "instance_type": subtype if subtype in {"Oracle", "MySQL", "Tomcat"} else ("Application" if ctype == "application" else "Custom"),
                "status": "Running" if status.lower() == "running" else "Down",
                "restart_count": 0,
                "cpu_percent": 0.0,
                "memory_percent": 0.0,
            }
        elif status.lower() != "running":
            candidates[key]["status"] = "Down"

    # keep payload manageable
    return list(candidates.values())[:100]


def infer_db_type(instance_metrics):
    types = {str(x.get("instance_type") or "") for x in instance_metrics}
    if "Oracle" in types:
        return "Oracle"
    if any("SQLServer" in str(x.get("instance_name") or "") for x in instance_metrics):
        return "SQLServer"
    if "MySQL" in types:
        return "MySQL"
    return "Other"


def build_payload():
    host = collect_host_metrics()
    process_samples = collect_top_processes()
    service_status = collect_service_status()
    instance_metrics = collect_instance_metrics(process_samples, service_status)
    db_type = infer_db_type(instance_metrics)

    payload = {
        "agent_name": AGENT_NAME,
        "timestamp": datetime.datetime.utcnow().isoformat(),
        "db_type": db_type,
        # Required by existing API contract, kept as infra-safe values.
        "active_sessions": 0,
        "db_cpu": float(host.get("host_cpu") or 0),
        "logical_reads": 0,
        "host_cpu": host["host_cpu"],
        "host_memory": host["host_memory"],
        "uptime": host["uptime"],
        "hostname": host["hostname"],
        "ip_address": host["ip_address"],
        "os_type": host["os_type"],
        "agent_version": host["agent_version"],
        "environment": host["environment"],
        "disk_used_percent": host["disk_used_percent"],
        "net_in_bytes": host["net_in_bytes"],
        "net_out_bytes": host["net_out_bytes"],
        "process_samples": process_samples,
        "service_status": service_status,
        "instance_metrics": instance_metrics,
        # Explicit component list for future dedicated endpoint/UI enrichments.
        "infra_components": {
            "databases": [x for x in instance_metrics if str(x.get("instance_type")) in {"Oracle", "MySQL"} or "sql" in str(x.get("instance_name") or "").lower()],
            "applications": [x for x in instance_metrics if str(x.get("instance_type")) in {"Tomcat", "Application"}],
            "services_count": len(service_status),
        },
    }
    return payload


def authenticate():
    global AGENT_TOKEN
    try:
        data = {
            "username": USERNAME,
            "password": PASSWORD
        }
        response = requests.post(LOGIN_URL, data=data, timeout=10)
        if response.status_code == 200:
            token_data = response.json()
            AGENT_TOKEN = token_data.get("access_token", "")
            print("Successfully authenticated and obtained token.")
            return True
        else:
            print(f"Authentication failed: {response.status_code} - {response.text}")
            return False
    except Exception as e:
        print(f"Authentication error: {e}")
        return False


def send_payload(payload):
    global AGENT_TOKEN
    headers = {"Content-Type": "application/json"}
    if AGENT_TOKEN:
        headers["X-Agent-Token"] = AGENT_TOKEN
        headers["Authorization"] = f"Bearer {AGENT_TOKEN}"
        
    response = requests.post(API_URL, data=json.dumps(payload), headers=headers, timeout=20)
    
    if response.status_code == 401:
        print("Received 401 Unauthorized, attempting to re-authenticate...")
        if authenticate():
            if AGENT_TOKEN:
                headers["X-Agent-Token"] = AGENT_TOKEN
                headers["Authorization"] = f"Bearer {AGENT_TOKEN}"
            response = requests.post(API_URL, data=json.dumps(payload), headers=headers, timeout=20)

    if response.status_code >= 400:
        raise RuntimeError(f"API {response.status_code}: {response.text[:500]}")
    return response


def main():
    print(f"ACTMON INFRA AGENT started: {AGENT_NAME}")
    print(f"POST -> {API_URL}")
    
    if USERNAME and PASSWORD:
        print(f"Authenticating as {USERNAME}...")
        authenticate()

    while True:
        try:
            payload = build_payload()
            resp = send_payload(payload)
            print(
                f"[{datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] "
                f"ok={resp.status_code} host_cpu={payload['host_cpu']:.1f}% "
                f"mem={payload['host_memory']:.1f}% services={len(payload['service_status'])} "
                f"instances={len(payload['instance_metrics'])}"
            )
        except Exception as ex:
            print(f"[{datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] ERROR: {ex}")
        time.sleep(max(5, INTERVAL))


if __name__ == "__main__":
    main()
