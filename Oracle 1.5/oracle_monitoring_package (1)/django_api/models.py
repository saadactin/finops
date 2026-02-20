

from django.db import models

class Agent(models.Model):
    DB_TYPE_CHOICES = [
        ("Oracle", "Oracle"),
        ("SQLServer", "SQL Server"),
        ("MySQL", "MySQL"),
        ("PostgreSQL", "PostgreSQL"),
        ("Other", "Other"),
    ]
    ENV_CHOICES = [
        ("Production", "Production"),
        ("UAT", "UAT"),
        ("Development", "Development"),
    ]

    agent_name = models.CharField(max_length=100, unique=True)
    hostname = models.CharField(max_length=255, blank=True, default="")
    ip_address = models.CharField(max_length=64, blank=True, default="")
    os_type = models.CharField(max_length=64, blank=True, default="")
    agent_version = models.CharField(max_length=32, blank=True, default="")
    auth_token = models.CharField(max_length=128, blank=True, default="")
    db_type = models.CharField(max_length=32, choices=DB_TYPE_CHOICES, default="Oracle")
    environment = models.CharField(max_length=32, choices=ENV_CHOICES, default="Development")
    last_heartbeat = models.DateTimeField(null=True, blank=True)
    last_seen_uptime = models.BigIntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        indexes = [
            models.Index(fields=["environment", "os_type"]),
            models.Index(fields=["db_type", "last_heartbeat"]),
            models.Index(fields=["last_heartbeat"]),
        ]
        ordering = ["agent_name"]


class AgentHeartbeat(models.Model):
    agent = models.ForeignKey(Agent, on_delete=models.CASCADE, related_name="heartbeats")
    timestamp = models.DateTimeField()
    uptime = models.BigIntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        indexes = [
            models.Index(fields=["agent", "timestamp"]),
        ]
        ordering = ["-timestamp"]


class AgentMetric(models.Model):
    agent_name = models.CharField(max_length=100)
    timestamp = models.DateTimeField()
    created_at = models.DateTimeField(auto_now_add=True)

    active_sessions = models.IntegerField()
    db_cpu = models.FloatField()
    logical_reads = models.BigIntegerField()

    host_cpu = models.FloatField()
    host_memory = models.FloatField()
    uptime = models.BigIntegerField()

    class Meta:
        indexes = [
            models.Index(fields=['agent_name', 'timestamp']),
        ]
        ordering = ['-timestamp']

    def __str__(self):
        return f"{self.agent_name} - {self.timestamp}"


class SystemMetric(models.Model):
    agent = models.ForeignKey(Agent, on_delete=models.CASCADE, related_name="system_metrics")
    timestamp = models.DateTimeField()
    cpu_percent = models.FloatField(default=0)
    memory_percent = models.FloatField(default=0)
    logical_reads = models.BigIntegerField(default=0)
    disk_used_percent = models.FloatField(default=0)
    net_in_bytes = models.BigIntegerField(default=0)
    net_out_bytes = models.BigIntegerField(default=0)

    class Meta:
        indexes = [
            models.Index(fields=["agent", "timestamp"]),
        ]
        ordering = ["-timestamp"]


class InstanceMetric(models.Model):
    STATUS_CHOICES = [("Running", "Running"), ("Down", "Down")]
    INSTANCE_TYPES = [
        ("Oracle", "Oracle"),
        ("MySQL", "MySQL"),
        ("Application", "Application"),
        ("Tomcat", "Tomcat"),
        ("Custom", "Custom"),
    ]

    agent = models.ForeignKey(Agent, on_delete=models.CASCADE, related_name="instances")
    timestamp = models.DateTimeField()
    instance_name = models.CharField(max_length=128)
    instance_type = models.CharField(max_length=32, choices=INSTANCE_TYPES, default="Custom")
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default="Running")
    restart_count = models.IntegerField(default=0)
    cpu_percent = models.FloatField(default=0)
    memory_percent = models.FloatField(default=0)

    class Meta:
        indexes = [
            models.Index(fields=["agent", "timestamp"]),
            models.Index(fields=["instance_name", "timestamp"]),
        ]
        ordering = ["-timestamp"]


class ProcessSample(models.Model):
    agent = models.ForeignKey(Agent, on_delete=models.CASCADE, related_name="process_samples")
    timestamp = models.DateTimeField()
    pid = models.IntegerField(default=0)
    name = models.CharField(max_length=256)
    cpu_percent = models.FloatField(default=0)
    memory_percent = models.FloatField(default=0)

    class Meta:
        indexes = [
            models.Index(fields=["agent", "timestamp"]),
        ]
        ordering = ["-timestamp"]


class ServiceStatus(models.Model):
    STATUS_CHOICES = [("Running", "Running"), ("Stopped", "Stopped")]
    agent = models.ForeignKey(Agent, on_delete=models.CASCADE, related_name="service_statuses")
    timestamp = models.DateTimeField()
    service_name = models.CharField(max_length=256)
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default="Running")
    restart_count = models.IntegerField(default=0)
    auto_restart_enabled = models.BooleanField(default=False)

    class Meta:
        indexes = [
            models.Index(fields=["agent", "timestamp"]),
            models.Index(fields=["service_name", "timestamp"]),
        ]
        ordering = ["-timestamp"]


class Incident(models.Model):
    SEVERITY_CHOICES = [("Critical", "Critical"), ("Warning", "Warning"), ("Info", "Info")]

    agent = models.ForeignKey(Agent, on_delete=models.CASCADE, related_name="incidents")
    instance_name = models.CharField(max_length=128, blank=True, default="")
    severity = models.CharField(max_length=16, choices=SEVERITY_CHOICES, default="Info")
    description = models.TextField()
    start_time = models.DateTimeField()
    end_time = models.DateTimeField(null=True, blank=True)
    is_active = models.BooleanField(default=True)

    class Meta:
        indexes = [
            models.Index(fields=["agent", "is_active", "severity"]),
            models.Index(fields=["start_time"]),
        ]
        ordering = ["-start_time"]


class DowntimeHistory(models.Model):
    agent = models.ForeignKey(Agent, on_delete=models.CASCADE, related_name="downtime_records")
    instance_name = models.CharField(max_length=128, blank=True, default="")
    instance_type = models.CharField(max_length=32, default="Custom")
    down_start = models.DateTimeField()
    recovered_at = models.DateTimeField(null=True, blank=True)
    duration_seconds = models.BigIntegerField(default=0)

    class Meta:
        indexes = [
            models.Index(fields=["agent", "down_start"]),
        ]
        ordering = ["-down_start"]


class SLASummary(models.Model):
    agent = models.ForeignKey(Agent, on_delete=models.CASCADE, related_name="sla_summaries")
    month = models.CharField(max_length=7)  # YYYY-MM
    uptime_percentage = models.FloatField(default=100)
    total_downtime_seconds = models.BigIntegerField(default=0)
    mttr_seconds = models.BigIntegerField(default=0)
    mtbf_seconds = models.BigIntegerField(default=0)

    class Meta:
        unique_together = ("agent", "month")
        indexes = [
            models.Index(fields=["month"]),
        ]


class WebNotification(models.Model):
    SEVERITY_CHOICES = [("Critical", "Critical"), ("Warning", "Warning"), ("Info", "Info")]
    agent = models.ForeignKey(Agent, on_delete=models.CASCADE, related_name="notifications")
    severity = models.CharField(max_length=16, choices=SEVERITY_CHOICES, default="Info")
    title = models.CharField(max_length=255)
    message = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True)
    is_read = models.BooleanField(default=False)

    class Meta:
        indexes = [
            models.Index(fields=["created_at", "severity"]),
            models.Index(fields=["agent", "is_read"]),
        ]
        ordering = ["-created_at"]


class WaitEventMetric(models.Model):
    snapshot = models.ForeignKey(AgentMetric, on_delete=models.CASCADE, related_name='wait_events')
    agent_name = models.CharField(max_length=100)
    timestamp = models.DateTimeField()
    event = models.CharField(max_length=256)
    wait_class = models.CharField(max_length=64, blank=True, default="")
    total_waits = models.BigIntegerField(default=0)
    time_waited_micro = models.BigIntegerField(default=0)

    class Meta:
        indexes = [
            models.Index(fields=['agent_name', 'timestamp']),
            models.Index(fields=['event', 'timestamp']),
        ]
        ordering = ['-timestamp']


class SqlPerformanceMetric(models.Model):
    snapshot = models.ForeignKey(AgentMetric, on_delete=models.CASCADE, related_name='sql_metrics')
    agent_name = models.CharField(max_length=100)
    timestamp = models.DateTimeField()
    sql_id = models.CharField(max_length=13)
    plan_hash_value = models.BigIntegerField(null=True, blank=True)
    parsing_schema_name = models.CharField(max_length=128, blank=True, default="")
    module = models.CharField(max_length=128, blank=True, default="")
    sql_text = models.TextField(blank=True, default="")
    executions_delta = models.BigIntegerField(default=0)
    elapsed_time_delta = models.BigIntegerField(default=0)
    cpu_time_delta = models.BigIntegerField(default=0)
    buffer_gets_delta = models.BigIntegerField(default=0)
    disk_reads_delta = models.BigIntegerField(default=0)
    rows_processed_delta = models.BigIntegerField(default=0)

    class Meta:
        indexes = [
            models.Index(fields=['agent_name', 'timestamp']),
            models.Index(fields=['sql_id', 'timestamp']),
        ]
        ordering = ['-timestamp']


class WaitSqlSample(models.Model):
    snapshot = models.ForeignKey(AgentMetric, on_delete=models.CASCADE, related_name='wait_sql_samples')
    agent_name = models.CharField(max_length=100)
    timestamp = models.DateTimeField()
    event = models.CharField(max_length=256)
    wait_class = models.CharField(max_length=64, blank=True, default="")
    sql_id = models.CharField(max_length=13)
    session_count = models.IntegerField(default=0)

    class Meta:
        indexes = [
            models.Index(fields=['agent_name', 'timestamp']),
            models.Index(fields=['event', 'timestamp']),
            models.Index(fields=['sql_id', 'timestamp']),
        ]
        ordering = ['-timestamp']


class OracleDbSnapshot(models.Model):
    agent_name = models.CharField(max_length=100)
    timestamp = models.DateTimeField()
    db_overview = models.JSONField(default=dict, blank=True)
    resource_utilization = models.JSONField(default=dict, blank=True)
    session_activity = models.JSONField(default=dict, blank=True)
    sql_performance = models.JSONField(default=dict, blank=True)
    tablespace_storage = models.JSONField(default=dict, blank=True)
    dataguard = models.JSONField(default=dict, blank=True)
    locks_contention = models.JSONField(default=dict, blank=True)
    background_process = models.JSONField(default=dict, blank=True)
    redo_archive = models.JSONField(default=dict, blank=True)
    backup_rman = models.JSONField(default=dict, blank=True)
    security = models.JSONField(default=dict, blank=True)
    alerts = models.JSONField(default=dict, blank=True)
    configuration = models.JSONField(default=dict, blank=True)
    health_score = models.FloatField(default=0)

    class Meta:
        indexes = [
            models.Index(fields=['agent_name', 'timestamp']),
        ]
        ordering = ['-timestamp']


class SqlServerDbSnapshot(models.Model):
    agent_name = models.CharField(max_length=100)
    timestamp = models.DateTimeField()
    db_overview = models.JSONField(default=dict, blank=True)
    resource_utilization = models.JSONField(default=dict, blank=True)
    session_activity = models.JSONField(default=dict, blank=True)
    sql_performance = models.JSONField(default=dict, blank=True)
    waits = models.JSONField(default=dict, blank=True)
    dataguard = models.JSONField(default=dict, blank=True)
    locks_contention = models.JSONField(default=dict, blank=True)
    background_process = models.JSONField(default=dict, blank=True)
    redo_archive = models.JSONField(default=dict, blank=True)
    backup_sqlserver = models.JSONField(default=dict, blank=True)
    security = models.JSONField(default=dict, blank=True)
    storage = models.JSONField(default=dict, blank=True)
    alerts = models.JSONField(default=dict, blank=True)
    configuration = models.JSONField(default=dict, blank=True)
    health_score = models.FloatField(default=0)

    class Meta:
        indexes = [
            models.Index(fields=['agent_name', 'timestamp']),
        ]
        ordering = ['-timestamp']
