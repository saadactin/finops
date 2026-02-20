from django.contrib import admin
from .models import (
    Agent,
    AgentHeartbeat,
    SystemMetric,
    InstanceMetric,
    ProcessSample,
    ServiceStatus,
    Incident,
    DowntimeHistory,
    SLASummary,
    WebNotification,
    AgentMetric,
    OracleDbSnapshot,
    WaitEventMetric,
    SqlPerformanceMetric,
    WaitSqlSample,
)


@admin.register(Agent)
class AgentAdmin(admin.ModelAdmin):
    list_display = ('agent_name', 'hostname', 'ip_address', 'os_type', 'environment', 'last_heartbeat')
    search_fields = ('agent_name', 'hostname', 'ip_address')
    list_filter = ('environment', 'os_type')


@admin.register(AgentHeartbeat)
class AgentHeartbeatAdmin(admin.ModelAdmin):
    list_display = ('agent', 'timestamp', 'uptime')
    list_filter = ('timestamp',)
    search_fields = ('agent__agent_name',)


@admin.register(SystemMetric)
class SystemMetricAdmin(admin.ModelAdmin):
    list_display = ('agent', 'timestamp', 'cpu_percent', 'memory_percent', 'disk_used_percent')
    list_filter = ('timestamp',)
    search_fields = ('agent__agent_name',)


@admin.register(InstanceMetric)
class InstanceMetricAdmin(admin.ModelAdmin):
    list_display = ('agent', 'timestamp', 'instance_name', 'instance_type', 'status', 'restart_count')
    list_filter = ('instance_type', 'status', 'timestamp')
    search_fields = ('agent__agent_name', 'instance_name')


@admin.register(ProcessSample)
class ProcessSampleAdmin(admin.ModelAdmin):
    list_display = ('agent', 'timestamp', 'pid', 'name', 'cpu_percent', 'memory_percent')
    list_filter = ('timestamp',)
    search_fields = ('agent__agent_name', 'name')


@admin.register(ServiceStatus)
class ServiceStatusAdmin(admin.ModelAdmin):
    list_display = ('agent', 'timestamp', 'service_name', 'status', 'restart_count', 'auto_restart_enabled')
    list_filter = ('status', 'timestamp')
    search_fields = ('agent__agent_name', 'service_name')


@admin.register(Incident)
class IncidentAdmin(admin.ModelAdmin):
    list_display = ('agent', 'instance_name', 'severity', 'start_time', 'is_active')
    list_filter = ('severity', 'is_active', 'start_time')
    search_fields = ('agent__agent_name', 'instance_name', 'description')


@admin.register(DowntimeHistory)
class DowntimeHistoryAdmin(admin.ModelAdmin):
    list_display = ('agent', 'instance_name', 'down_start', 'recovered_at', 'duration_seconds')
    list_filter = ('down_start',)
    search_fields = ('agent__agent_name', 'instance_name')


@admin.register(SLASummary)
class SLASummaryAdmin(admin.ModelAdmin):
    list_display = ('agent', 'month', 'uptime_percentage', 'total_downtime_seconds', 'mttr_seconds', 'mtbf_seconds')
    list_filter = ('month',)
    search_fields = ('agent__agent_name',)


@admin.register(WebNotification)
class WebNotificationAdmin(admin.ModelAdmin):
    list_display = ('agent', 'created_at', 'severity', 'title', 'is_read')
    list_filter = ('severity', 'is_read', 'created_at')
    search_fields = ('agent__agent_name', 'title', 'message')


@admin.register(OracleDbSnapshot)
class OracleDbSnapshotAdmin(admin.ModelAdmin):
    list_display = ('agent_name', 'timestamp', 'health_score')
    list_filter = ('agent_name', 'timestamp')
    search_fields = ('agent_name',)


@admin.register(AgentMetric)
class AgentMetricAdmin(admin.ModelAdmin):
    list_display = ('agent_name', 'timestamp', 'db_cpu', 'host_cpu', 'active_sessions')
    list_filter = ('agent_name', 'timestamp')
    search_fields = ('agent_name',)
    readonly_fields = ('timestamp', 'created_at')
    
    fieldsets = (
        ('Agent Info', {
            'fields': ('agent_name', 'timestamp', 'created_at')
        }),
        ('Database Metrics', {
            'fields': ('db_cpu', 'active_sessions', 'logical_reads')
        }),
        ('Host Metrics', {
            'fields': ('host_cpu', 'host_memory', 'uptime')
        }),
    )
    
    def has_add_permission(self, request):
        # Don't allow manual addition via admin
        return False


@admin.register(WaitEventMetric)
class WaitEventMetricAdmin(admin.ModelAdmin):
    list_display = ('agent_name', 'timestamp', 'event', 'wait_class', 'time_waited_micro')
    list_filter = ('agent_name', 'wait_class', 'timestamp')
    search_fields = ('agent_name', 'event')


@admin.register(SqlPerformanceMetric)
class SqlPerformanceMetricAdmin(admin.ModelAdmin):
    list_display = ('agent_name', 'timestamp', 'sql_id', 'cpu_time_delta', 'elapsed_time_delta', 'executions_delta')
    list_filter = ('agent_name', 'timestamp')
    search_fields = ('agent_name', 'sql_id', 'parsing_schema_name', 'module')


@admin.register(WaitSqlSample)
class WaitSqlSampleAdmin(admin.ModelAdmin):
    list_display = ('agent_name', 'timestamp', 'event', 'sql_id', 'session_count')
    list_filter = ('agent_name', 'event', 'timestamp')
    search_fields = ('agent_name', 'event', 'sql_id')
