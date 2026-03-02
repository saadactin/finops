

from django.db import models
from django.conf import settings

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
    infra_monitoring_enabled = models.BooleanField(default=True)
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


class UserInstanceAccess(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="instance_access")
    agent = models.ForeignKey(Agent, on_delete=models.CASCADE, related_name="user_access")
    can_view = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        unique_together = ("user", "agent")
        indexes = [
            models.Index(fields=["user", "can_view"]),
            models.Index(fields=["agent", "can_view"]),
        ]
        ordering = ["user__username", "agent__agent_name"]


class AppUserProfile(models.Model):
    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="app_profile")
    app_username = models.CharField(max_length=64, unique=True)
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        indexes = [
            models.Index(fields=["app_username"]),
            models.Index(fields=["is_active"]),
        ]
        ordering = ["app_username"]


class UserCloudAccess(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="cloud_access")
    cloud_account = models.ForeignKey("CloudAccount", on_delete=models.CASCADE, related_name="user_access")
    can_view = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        unique_together = ("user", "cloud_account")
        indexes = [
            models.Index(fields=["user", "can_view"]),
            models.Index(fields=["cloud_account", "can_view"]),
        ]
        ordering = ["user__username", "cloud_account__provider", "cloud_account__account_name"]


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


class MetricHourlyAgg(models.Model):
    agent = models.ForeignKey(Agent, on_delete=models.CASCADE, related_name="metric_hourly_agg")
    hour_bucket = models.DateTimeField()
    samples = models.IntegerField(default=0)
    avg_host_cpu = models.FloatField(default=0)
    max_host_cpu = models.FloatField(default=0)
    avg_db_cpu = models.FloatField(default=0)
    max_db_cpu = models.FloatField(default=0)
    avg_active_sessions = models.FloatField(default=0)
    max_active_sessions = models.FloatField(default=0)
    logical_reads_sum = models.BigIntegerField(default=0)
    risk_level = models.CharField(max_length=16, default="Info")

    class Meta:
        unique_together = ("agent", "hour_bucket")
        indexes = [
            models.Index(fields=["agent", "hour_bucket"]),
            models.Index(fields=["hour_bucket"]),
        ]
        ordering = ["-hour_bucket"]


class SqlHourlyAgg(models.Model):
    agent = models.ForeignKey(Agent, on_delete=models.CASCADE, related_name="sql_hourly_agg")
    hour_bucket = models.DateTimeField()
    sql_id = models.CharField(max_length=13)
    samples = models.IntegerField(default=0)
    total_executions = models.BigIntegerField(default=0)
    total_elapsed_micro = models.BigIntegerField(default=0)
    total_cpu_micro = models.BigIntegerField(default=0)
    total_buffer_gets = models.BigIntegerField(default=0)
    total_disk_reads = models.BigIntegerField(default=0)
    total_rows_processed = models.BigIntegerField(default=0)
    cpu_share_pct = models.FloatField(default=0)
    dominant_wait_event = models.CharField(max_length=256, blank=True, default="")

    class Meta:
        unique_together = ("agent", "hour_bucket", "sql_id")
        indexes = [
            models.Index(fields=["agent", "hour_bucket"]),
            models.Index(fields=["sql_id", "hour_bucket"]),
        ]
        ordering = ["-hour_bucket", "-total_cpu_micro"]


class PredictionFeatureStore(models.Model):
    agent = models.ForeignKey(Agent, on_delete=models.CASCADE, related_name="prediction_features")
    feature_time = models.DateTimeField()
    features = models.JSONField(default=dict, blank=True)
    risk_label = models.CharField(max_length=16, default="Info")
    target_db_cpu_next = models.FloatField(null=True, blank=True)
    target_host_cpu_next = models.FloatField(null=True, blank=True)

    class Meta:
        unique_together = ("agent", "feature_time")
        indexes = [
            models.Index(fields=["agent", "feature_time"]),
        ]
        ordering = ["-feature_time"]


class PredictionOutput(models.Model):
    agent = models.ForeignKey(Agent, on_delete=models.CASCADE, related_name="prediction_outputs")
    generated_at = models.DateTimeField(auto_now_add=True)
    basis_time = models.DateTimeField()
    metric_name = models.CharField(max_length=64)
    horizon_hours = models.IntegerField(default=1)
    predicted_value = models.FloatField(default=0)
    lower_bound = models.FloatField(default=0)
    upper_bound = models.FloatField(default=0)
    confidence = models.FloatField(default=0.5)
    model_name = models.CharField(max_length=64, default="linear_trend")
    model_version = models.CharField(max_length=32, default="v1")
    drivers = models.JSONField(default=list, blank=True)

    class Meta:
        unique_together = ("agent", "basis_time", "metric_name", "horizon_hours")
        indexes = [
            models.Index(fields=["agent", "metric_name", "basis_time"]),
            models.Index(fields=["basis_time"]),
        ]
        ordering = ["-basis_time", "metric_name", "horizon_hours"]


class RCAReport(models.Model):
    agent = models.ForeignKey(Agent, on_delete=models.CASCADE, related_name="rca_reports")
    generated_at = models.DateTimeField(auto_now_add=True)
    window_start = models.DateTimeField()
    window_end = models.DateTimeField()
    overall_severity = models.CharField(max_length=16, default="Info")
    summary_text = models.TextField(blank=True, default="")
    findings = models.JSONField(default=list, blank=True)
    recommendations = models.JSONField(default=list, blank=True)
    facts = models.JSONField(default=dict, blank=True)
    chart_payload = models.JSONField(default=dict, blank=True)
    top_sql_ids = models.JSONField(default=list, blank=True)
    top_wait_events = models.JSONField(default=list, blank=True)

    class Meta:
        unique_together = ("agent", "window_start", "window_end")
        indexes = [
            models.Index(fields=["agent", "generated_at"]),
            models.Index(fields=["window_start", "window_end"]),
        ]
        ordering = ["-generated_at"]


class CloudAccount(models.Model):
    PROVIDER_CHOICES = [
        ("Oracle", "Oracle"),
        ("Azure", "Azure"),
        ("AWS", "AWS"),
    ]
    ENV_CHOICES = [
        ("Production", "Production"),
        ("UAT", "UAT"),
        ("Development", "Development"),
    ]

    provider = models.CharField(max_length=16, choices=PROVIDER_CHOICES)
    account_name = models.CharField(max_length=128)
    tenant_identifier = models.CharField(max_length=255, blank=True, default="")
    region = models.CharField(max_length=64, blank=True, default="")
    environment = models.CharField(max_length=32, choices=ENV_CHOICES, default="Development")
    auth_mode = models.CharField(max_length=64, blank=True, default="API Key")
    oci_user_ocid = models.CharField(max_length=255, blank=True, default="")
    oci_fingerprint = models.CharField(max_length=128, blank=True, default="")
    oci_private_key_path = models.CharField(max_length=512, blank=True, default="")
    oci_private_key_content = models.TextField(blank=True, default="")
    oci_passphrase = models.CharField(max_length=255, blank=True, default="")
    aws_access_key_id = models.CharField(max_length=255, blank=True, default="")
    aws_secret_access_key = models.CharField(max_length=255, blank=True, default="")
    aws_session_token = models.TextField(blank=True, default="")
    aws_account_id = models.CharField(max_length=64, blank=True, default="")
    azure_tenant_id = models.CharField(max_length=128, blank=True, default="")
    azure_client_id = models.CharField(max_length=128, blank=True, default="")
    azure_client_secret = models.CharField(max_length=255, blank=True, default="")
    azure_subscription_id = models.CharField(max_length=128, blank=True, default="")
    auto_discovery_enabled = models.BooleanField(default=True)
    last_discovery_at = models.DateTimeField(null=True, blank=True)
    notes = models.TextField(blank=True, default="")
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        indexes = [
            models.Index(fields=["provider", "is_active"]),
            models.Index(fields=["account_name"]),
        ]
        ordering = ["provider", "account_name"]


class RegisteredInfraTarget(models.Model):
    TARGET_CHOICES = [
        ("database", "Database"),
        ("application", "Application"),
        ("service", "Service"),
    ]

    STATUS_CHOICES = [
        ("Pending", "Pending"),
        ("Monitoring", "Monitoring"),
        ("Disabled", "Disabled"),
    ]

    agent = models.ForeignKey(Agent, on_delete=models.CASCADE, related_name="registered_targets")
    target_type = models.CharField(max_length=32, choices=TARGET_CHOICES)
    target_name = models.CharField(max_length=255)
    target_subtype = models.CharField(max_length=64, blank=True, default="")
    source = models.CharField(max_length=64, blank=True, default="auto_detected")
    details = models.JSONField(default=dict, blank=True)
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default="Monitoring")
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        unique_together = ("agent", "target_type", "target_name", "target_subtype")
        indexes = [
            models.Index(fields=["agent", "target_type", "is_active"]),
            models.Index(fields=["target_name"]),
        ]
        ordering = ["agent__agent_name", "target_type", "target_name"]


class OracleTenancy(models.Model):
    cloud_account = models.ForeignKey(CloudAccount, on_delete=models.CASCADE, related_name="oracle_tenancies")
    tenancy_name = models.CharField(max_length=128)
    tenancy_ocid = models.CharField(max_length=255, blank=True, default="")
    home_region = models.CharField(max_length=64, blank=True, default="")
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        indexes = [
            models.Index(fields=["cloud_account", "tenancy_name"]),
            models.Index(fields=["tenancy_ocid"]),
        ]
        ordering = ["tenancy_name"]


class OracleCompartment(models.Model):
    tenancy = models.ForeignKey(OracleTenancy, on_delete=models.CASCADE, related_name="compartments")
    compartment_name = models.CharField(max_length=128)
    compartment_ocid = models.CharField(max_length=255, blank=True, default="")
    parent_compartment = models.CharField(max_length=128, blank=True, default="root")
    lifecycle_state = models.CharField(max_length=32, blank=True, default="ACTIVE")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        indexes = [
            models.Index(fields=["tenancy", "compartment_name"]),
            models.Index(fields=["compartment_ocid"]),
        ]
        ordering = ["compartment_name"]


class OracleResource(models.Model):
    RESOURCE_CHOICES = [
        ("instance", "Instance"),
        ("storage", "Storage"),
        ("database", "Database"),
        ("networking", "Networking"),
        ("object_storage", "Object Storage"),
        ("other", "Other"),
    ]

    compartment = models.ForeignKey(OracleCompartment, on_delete=models.CASCADE, related_name="resources")
    resource_type = models.CharField(max_length=16, choices=RESOURCE_CHOICES, default="instance")
    resource_name = models.CharField(max_length=255)
    resource_ocid = models.CharField(max_length=255, blank=True, default="")
    lifecycle_state = models.CharField(max_length=32, blank=True, default="RUNNING")
    shape_or_tier = models.CharField(max_length=128, blank=True, default="")
    size_gb = models.FloatField(default=0)
    metadata = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        indexes = [
            models.Index(fields=["compartment", "resource_type"]),
            models.Index(fields=["resource_name"]),
        ]
        ordering = ["resource_type", "resource_name"]


class AwsResource(models.Model):
    RESOURCE_CHOICES = [
        ("instance", "Instance"),
        ("storage", "Storage"),
        ("database", "Database"),
        ("networking", "Networking"),
        ("object_storage", "Object Storage"),
        ("other", "Other"),
    ]

    cloud_account = models.ForeignKey(CloudAccount, on_delete=models.CASCADE, related_name="aws_resources")
    region = models.CharField(max_length=64, blank=True, default="")
    service_name = models.CharField(max_length=128, blank=True, default="")
    resource_type = models.CharField(max_length=16, choices=RESOURCE_CHOICES, default="instance")
    resource_name = models.CharField(max_length=255)
    resource_id = models.CharField(max_length=255, blank=True, default="")
    lifecycle_state = models.CharField(max_length=32, blank=True, default="RUNNING")
    shape_or_tier = models.CharField(max_length=128, blank=True, default="")
    size_gb = models.FloatField(default=0)
    metadata = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        indexes = [
            models.Index(fields=["cloud_account", "region"]),
            models.Index(fields=["cloud_account", "resource_type"]),
            models.Index(fields=["resource_name"]),
        ]
        ordering = ["region", "resource_type", "resource_name"]


class AzureResource(models.Model):
    RESOURCE_CHOICES = [
        ("instance", "Instance"),
        ("storage", "Storage"),
        ("database", "Database"),
        ("networking", "Networking"),
        ("object_storage", "Object Storage"),
        ("other", "Other"),
    ]

    cloud_account = models.ForeignKey(CloudAccount, on_delete=models.CASCADE, related_name="azure_resources")
    subscription_id = models.CharField(max_length=128, blank=True, default="")
    resource_group = models.CharField(max_length=255, blank=True, default="")
    region = models.CharField(max_length=64, blank=True, default="")
    service_name = models.CharField(max_length=128, blank=True, default="")
    resource_type = models.CharField(max_length=16, choices=RESOURCE_CHOICES, default="other")
    resource_name = models.CharField(max_length=255)
    resource_id = models.CharField(max_length=512, blank=True, default="")
    lifecycle_state = models.CharField(max_length=32, blank=True, default="UNKNOWN")
    shape_or_tier = models.CharField(max_length=128, blank=True, default="")
    size_gb = models.FloatField(default=0)
    metadata = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        indexes = [
            models.Index(fields=["cloud_account", "region"]),
            models.Index(fields=["cloud_account", "resource_type"]),
            models.Index(fields=["subscription_id"]),
            models.Index(fields=["resource_name"]),
        ]
        ordering = ["region", "resource_group", "resource_type", "resource_name"]


class MongoConnection(models.Model):
    name = models.CharField(max_length=100, unique=True)
    protocol = models.CharField(max_length=20, default='mongodb://')
    host = models.CharField(max_length=255)
    port = models.IntegerField(null=True, blank=True)
    database = models.CharField(max_length=100, blank=True, default='')
    username = models.CharField(max_length=100, blank=True, default='')
    password = models.CharField(max_length=255, blank=True, default='')
    auth_source = models.CharField(max_length=100, blank=True, default='')
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return self.name


class PostgresConnection(models.Model):
    name = models.CharField(max_length=100, unique=True)
    host = models.CharField(max_length=255)
    port = models.IntegerField(null=True, blank=True, default=5432)
    database = models.CharField(max_length=100, default='postgres', blank=True)
    username = models.CharField(max_length=100, blank=True, default='')
    password = models.CharField(max_length=255, blank=True, default='')
    sslmode = models.CharField(max_length=32, blank=True, default='')
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return self.name


class ClickhouseConnection(models.Model):
    PROTOCOL_CHOICES = [
        ('native', 'Native'),
        ('http', 'HTTP'),
    ]

    name = models.CharField(max_length=100, unique=True)
    host = models.CharField(max_length=255)
    port = models.IntegerField(null=True, blank=True, default=9000)
    database = models.CharField(max_length=100, default='default', blank=True)
    username = models.CharField(max_length=100, blank=True, default='')
    password = models.CharField(max_length=255, blank=True, default='')
    protocol = models.CharField(max_length=16, choices=PROTOCOL_CHOICES, default='native')
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return self.name


class MySQLConnection(models.Model):
    name = models.CharField(max_length=100, unique=True)
    host = models.CharField(max_length=255)
    port = models.IntegerField(null=True, blank=True, default=3306)
    database = models.CharField(max_length=100, default='', blank=True)
    username = models.CharField(max_length=100, blank=True, default='')
    password = models.CharField(max_length=255, blank=True, default='')
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return self.name


class OracleConnection(models.Model):
    name = models.CharField(max_length=100, unique=True)
    host = models.CharField(max_length=255)
    port = models.IntegerField(null=True, blank=True, default=1521)
    service_name = models.CharField(max_length=100, blank=True, default='')
    sid = models.CharField(max_length=100, blank=True, default='')
    username = models.CharField(max_length=100, blank=True, default='')
    password = models.CharField(max_length=255, blank=True, default='')
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return self.name
