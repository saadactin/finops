from django.contrib import admin
from django.contrib.auth.models import User
from django.contrib.auth.admin import UserAdmin as DjangoUserAdmin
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
    MetricHourlyAgg,
    SqlHourlyAgg,
    PredictionFeatureStore,
    PredictionOutput,
    RCAReport,
    CloudAccount,
    OracleTenancy,
    OracleCompartment,
    OracleResource,
    AwsResource,
    AzureResource,
    AppUserProfile,
    UserCloudAccess,
    UserInstanceAccess,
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


@admin.register(MetricHourlyAgg)
class MetricHourlyAggAdmin(admin.ModelAdmin):
    list_display = ('agent', 'hour_bucket', 'avg_db_cpu', 'max_db_cpu', 'avg_host_cpu', 'risk_level')
    list_filter = ('risk_level', 'hour_bucket')
    search_fields = ('agent__agent_name',)


@admin.register(SqlHourlyAgg)
class SqlHourlyAggAdmin(admin.ModelAdmin):
    list_display = ('agent', 'hour_bucket', 'sql_id', 'total_cpu_micro', 'cpu_share_pct', 'dominant_wait_event')
    list_filter = ('hour_bucket',)
    search_fields = ('agent__agent_name', 'sql_id', 'dominant_wait_event')


@admin.register(PredictionFeatureStore)
class PredictionFeatureStoreAdmin(admin.ModelAdmin):
    list_display = ('agent', 'feature_time', 'risk_label', 'target_db_cpu_next', 'target_host_cpu_next')
    list_filter = ('risk_label', 'feature_time')
    search_fields = ('agent__agent_name',)


@admin.register(PredictionOutput)
class PredictionOutputAdmin(admin.ModelAdmin):
    list_display = ('agent', 'basis_time', 'metric_name', 'horizon_hours', 'predicted_value', 'confidence')
    list_filter = ('metric_name', 'horizon_hours', 'basis_time')
    search_fields = ('agent__agent_name',)


@admin.register(RCAReport)
class RCAReportAdmin(admin.ModelAdmin):
    list_display = ('agent', 'window_start', 'window_end', 'overall_severity', 'generated_at')
    list_filter = ('overall_severity', 'generated_at')
    search_fields = ('agent__agent_name',)


@admin.register(CloudAccount)
class CloudAccountAdmin(admin.ModelAdmin):
    list_display = ("provider", "account_name", "tenant_identifier", "region", "environment", "is_active")
    list_filter = ("provider", "environment", "is_active")
    search_fields = ("account_name", "tenant_identifier", "region")


@admin.register(OracleTenancy)
class OracleTenancyAdmin(admin.ModelAdmin):
    list_display = ("tenancy_name", "cloud_account", "tenancy_ocid", "home_region", "is_active")
    list_filter = ("cloud_account", "is_active")
    search_fields = ("tenancy_name", "tenancy_ocid")


@admin.register(OracleCompartment)
class OracleCompartmentAdmin(admin.ModelAdmin):
    list_display = ("compartment_name", "tenancy", "parent_compartment", "lifecycle_state")
    list_filter = ("tenancy", "lifecycle_state")
    search_fields = ("compartment_name", "compartment_ocid")


@admin.register(OracleResource)
class OracleResourceAdmin(admin.ModelAdmin):
    list_display = ("resource_name", "compartment", "resource_type", "lifecycle_state", "size_gb")
    list_filter = ("resource_type", "lifecycle_state")
    search_fields = ("resource_name", "resource_ocid")


@admin.register(AwsResource)
class AwsResourceAdmin(admin.ModelAdmin):
    list_display = ("resource_name", "cloud_account", "region", "service_name", "resource_type", "lifecycle_state", "size_gb")
    list_filter = ("cloud_account", "region", "resource_type", "lifecycle_state")
    search_fields = ("resource_name", "resource_id", "service_name")


@admin.register(AzureResource)
class AzureResourceAdmin(admin.ModelAdmin):
    list_display = ("resource_name", "cloud_account", "subscription_id", "region", "resource_group", "service_name", "resource_type", "lifecycle_state")
    list_filter = ("cloud_account", "subscription_id", "region", "resource_type", "lifecycle_state")
    search_fields = ("resource_name", "resource_id", "resource_group", "service_name")


@admin.register(UserInstanceAccess)
class UserInstanceAccessAdmin(admin.ModelAdmin):
    list_display = ("user", "agent", "can_view", "updated_at")
    list_filter = ("can_view",)
    search_fields = ("user__username", "agent__agent_name")


@admin.register(UserCloudAccess)
class UserCloudAccessAdmin(admin.ModelAdmin):
    list_display = ("user", "cloud_account", "can_view", "updated_at")
    list_filter = ("can_view", "cloud_account__provider")
    search_fields = ("user__username", "cloud_account__account_name", "cloud_account__provider")


@admin.register(AppUserProfile)
class AppUserProfileAdmin(admin.ModelAdmin):
    list_display = ("app_username", "user", "is_active", "updated_at")
    list_filter = ("is_active",)
    search_fields = ("app_username", "user__username")


class AppUserProfileInline(admin.StackedInline):
    model = AppUserProfile
    extra = 0
    max_num = 1


class UserInstanceAccessInline(admin.TabularInline):
    model = UserInstanceAccess
    extra = 0
    autocomplete_fields = ("agent",)


class UserCloudAccessInline(admin.TabularInline):
    model = UserCloudAccess
    extra = 0
    autocomplete_fields = ("cloud_account",)


class UserAdmin(DjangoUserAdmin):
    inlines = [AppUserProfileInline, UserInstanceAccessInline, UserCloudAccessInline]


try:
    admin.site.unregister(User)
except admin.sites.NotRegistered:
    pass
admin.site.register(User, UserAdmin)
